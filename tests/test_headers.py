#!/usr/bin/python3
# fmt: off

# http-security-test - HTTP security header analysis
# Copyright (C) 2026  Mario Vilas
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

import collections
import os
import pathlib
from unittest import mock

import pytest

import http_security_test as headers
from http_security_test import csp, hsts, isolation, message, policies, references, response
from http_security_test.exchange import Exchange
from http_security_test.message import Request, Response


def _ex(headers=None, url="https://example.com/", status=200, raw=None, request_raw=None):
    """One exchange from a header mapping, for the tests that predate types.

    `raw` and `request_raw` feed the response's and request's own `raw` field,
    which is what `report()` now reads instead of taking `raw=`/`request_raw=`
    arguments of its own.
    """
    pairs = []
    for name, value in (headers or {}).items():
        for one in ([value] if isinstance(value, str) else value):
            pairs.append((name, one))
    return Exchange(
        Request.from_parts(url=url, raw=request_raw),
        Response.from_parts(status=status, headers=pairs, raw=raw),
    )


def _url(secure=True, host=None):
    """A URL whose scheme and host analyze() reads back out, for the tests
    that predate Exchange and used to pass secure=/host= directly."""
    return "%s://%s/" % ("https" if secure else "http", host or "example.com")


def test_analyze_takes_an_exchange_and_returns_findings():
    codes = {f.code for f in headers.analyze(_ex())}
    assert "csp-missing" in codes


def test_the_scheme_comes_from_the_url_not_from_an_argument():
    # Over plaintext a browser ignores HSTS entirely, so its absence is not a
    # defect. That used to be `secure=False`; it is now a fact about the URL.
    over_tls = {f.code for f in headers.analyze(_ex(url="https://example.com/"))}
    plaintext = {f.code for f in headers.analyze(_ex(url="http://example.com/"))}
    assert "hsts-missing" in over_tls
    assert "hsts-missing" not in plaintext


def test_an_unparseable_url_disables_the_scheme_dependent_check():
    # A missing input disables the checks that need it. It never defaults them.
    codes = {f.code for f in headers.analyze(_ex(url="::::"))}
    assert "hsts-missing" not in codes


def test_inventory_takes_an_exchange():
    found = headers.inventory(_ex({"X-Frame-Options": "DENY"}))
    assert found["security"]["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" in found["missing"]


def test_the_old_entry_points_are_gone():
    # No compatibility shim was wanted. A caller who kept the old call gets an
    # AttributeError now rather than a silently different analysis.
    assert not hasattr(headers, "analyze_all")


# The representation-scoped headers a bare redirect used to be scolded for.
# Permissions-Policy and Cross-Origin-Embedder-Policy belong by the identical
# reasoning as the original six and are pinned here too, but coep-missing
# cannot join this set: _suppress_redundant's sibling rule already excuses it
# whenever COOP does not ask for isolation (see _seeks_isolation in
# isolation.py), so it is only ever a candidate when COOP is *present* as
# same-origin -- and a present COOP is then no longer itself missing.
# coop-missing and coep-missing can therefore never appear together in one
# exchange, so this set carries the seven that can, and coep-missing gets its
# own tests below instead.
REPRESENTATION_MISSING = {
    "csp-missing", "coop-missing", "corp-missing", "pp-missing",
    "rp-missing", "xcto-missing", "xfo-missing",
}


def test_a_bare_redirect_is_not_scolded_for_headers_it_has_nothing_to_protect():
    # Measured before the fix: a bare 301 emitted hsts-missing and pp-missing
    # only. coep-missing was never a candidate on a bare redirect to begin
    # with -- COOP is absent, so the sibling rule above already excused it,
    # which is exactly why it needs its own test instead of a place in the set.
    codes = {f.code for f in headers.analyze(_ex({"Location": "https://example.com/next"},
                                                  status=301))}
    assert not (codes & REPRESENTATION_MISSING)
    assert "coep-missing" not in codes


def test_a_redirect_seeking_isolation_is_not_scolded_for_coep_either():
    # coep-missing only survives the sibling-suppression rule once COOP asks
    # for isolation, so this is the case that actually exercises the fix for
    # Cross-Origin-Embedder-Policy. Measured before the fix, this combination
    # emitted coep-missing and pp-missing alongside the correct hsts-missing.
    codes = {f.code for f in headers.analyze(_ex(
        {"Cross-Origin-Opener-Policy": "same-origin"}, status=301))}
    assert "coep-missing" not in codes
    assert "pp-missing" not in codes


def test_hsts_is_still_demanded_on_a_redirect():
    # A redirect over https is precisely where HSTS matters, so it is NOT in
    # the suppressed set. Getting this wrong would make per-hop analysis
    # worthless rather than merely noisy.
    codes = {f.code for f in headers.analyze(_ex({}, status=301))}
    assert "hsts-missing" in codes


def test_a_200_still_gets_the_seven_unconditional_ones():
    codes = {f.code for f in headers.analyze(_ex({}, status=200))}
    assert REPRESENTATION_MISSING <= codes


def test_a_200_still_gets_coep_missing_when_it_is_a_candidate():
    # coep-missing needs COOP: same-origin present to be a candidate at all
    # (see the comment on REPRESENTATION_MISSING above), which is why this is
    # not a bare {}.
    codes = {f.code for f in headers.analyze(_ex(
        {"Cross-Origin-Opener-Policy": "same-origin"}, status=200))}
    assert "pp-missing" in codes
    assert "coep-missing" in codes


def test_an_unknown_status_still_gets_the_seven_unconditional_ones():
    # Absent status disables nothing: not knowing the status is not evidence
    # that the response carried no representation.
    codes = {f.code for f in headers.analyze(_ex({}, status=None))}
    assert REPRESENTATION_MISSING <= codes


# ---------------------------------------------------------------------------
# Per-header analyzers
# ---------------------------------------------------------------------------
# Each case is (header, value, expected codes). analyze() looks at one header in
# isolation, so these never involve suppression.

# A policy that is clean on every coverage code, so a case built on it reports
# only what its own extra directive adds.
CLEAN_CSP = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"

ANALYZER_CASES = [
    # Content-Security-Policy
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'", []),
    ("Content-Security-Policy", "default-src 'self'", ["csp-no-frame-ancestors", "csp-no-base-uri"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'unsafe-inline'", ["csp-unsafe-inline"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'unsafe-eval'", ["csp-unsafe-eval"]),
    ("Content-Security-Policy", "img-src 'self'; base-uri 'none'; frame-ancestors 'none'", ["csp-no-default-src", "csp-no-object-src"]),
    ("Content-Security-Policy", "default-src *; base-uri 'none'; frame-ancestors 'none'", ["csp-wildcard"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors *", ["csp-frame-ancestors-wildcard"]),
    # A host-part of `*` is a wildcard however it is spelled: unschemed it is
    # every host, schemed it is every host on that scheme (http and https only)
    ("Content-Security-Policy", CLEAN_CSP + "; script-src https://*", ["csp-plain-scheme"]),
    ("Content-Security-Policy", CLEAN_CSP + "; script-src HTTPS://*", ["csp-plain-scheme"]),
    ("Content-Security-Policy", CLEAN_CSP + "; img-src *:*", ["csp-wildcard"]),
    ("Content-Security-Policy", CLEAN_CSP + "; img-src *:443", ["csp-wildcard"]),
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri *", ["csp-wildcard"]),
    ("Content-Security-Policy", "default-src *; frame-ancestors 'none'; base-uri *", ["csp-wildcard"]),
    # a correct configuration (vercel.com), and a spelling that matches nothing
    ("Content-Security-Policy", CLEAN_CSP + "; script-src chrome-extension://*", []),
    # Chromium reads a `*` host as matching a URL with no host at all (Blink
    # HostMatches(source, "") for a non-standard URL), so this admits every
    # data: script there; Firefox matches nothing. One engine open is enough.
    ("Content-Security-Policy", CLEAN_CSP + "; script-src data://*", ["csp-plain-scheme"]),
    ("Content-Security-Policy", CLEAN_CSP + "; img-src data://*", []),
    ("Content-Security-Policy", CLEAN_CSP + "; img-src data://*", []),
    # a path is a real restriction
    ("Content-Security-Policy", CLEAN_CSP + "; script-src https://*/static/", []),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors https://*", ["csp-frame-ancestors-wildcard"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors http://*:*", ["csp-frame-ancestors-wildcard", "csp-http-source"]),
    # present and empty: allows nothing, wildcards nothing
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors", []),
    # a nonce switches off 'unsafe-inline'; only 'strict-dynamic' switches off the allowlist
    ("Content-Security-Policy", CLEAN_CSP + "; script-src 'nonce-r4nd0mV4lue=' https:", ["csp-plain-scheme"]),
    ("Content-Security-Policy", CLEAN_CSP + "; script-src 'sha256-AbC=' data:", ["csp-plain-scheme"]),
    ("Content-Security-Policy", CLEAN_CSP + "; script-src 'nonce-r4nd0mV4lue=' 'strict-dynamic' https:", []),
    # A nonce or hash a browser drops excuses nothing: 'unsafe-inline' stays
    # live, and the source is reported -- as an error when no parser can read
    # it at all, as a warning when it is readable but not the grammar
    ("Content-Security-Policy", CLEAN_CSP + "; script-src 'self' 'unsafe-inline' 'nonce-'", ["csp-unsafe-inline", "csp-invalid-nonce-hash"]),
    ("Content-Security-Policy", CLEAN_CSP + "; script-src 'self' 'unsafe-inline' 'nonce-ab=cd'", ["csp-unsafe-inline", "csp-invalid-nonce-hash"]),
    # A nonce or a hash makes browsers ignore 'unsafe-inline' in the same list,
    # which is why strict-CSP guidance tells you to serve both
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'nonce-r4nd0mV4lue=' 'strict-dynamic' 'unsafe-inline' https:", []),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; style-src 'sha384-AbC=' 'unsafe-inline'", []),
    # ...but only in the list that carries it: script-src and style-src are
    # evaluated separately
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'nonce-r4nd0mV4lue=' 'unsafe-inline'; style-src 'unsafe-inline'", ["csp-unsafe-inline-style"]),
    # Inline scripts and inline styles are different defects: a nonced script-src
    # still stops script injection, whatever style-src allows, so they are
    # reported separately rather than as one verdict on the policy.
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; style-src 'unsafe-inline'", ["csp-unsafe-inline-style"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'", ["csp-unsafe-inline", "csp-unsafe-inline-style"]),
    # Inline content is governed by -elem (an inline <script> or <style>) and
    # -attr (an event handler or a style attribute), each falling back to its
    # base directive and then to default-src. Checking only the base directive
    # misses a policy that overrides one surface.
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'self'; script-src-elem 'unsafe-inline'", ["csp-unsafe-inline"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'self'; script-src-attr 'unsafe-inline'", ["csp-unsafe-inline"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; style-src 'self'; style-src-elem 'unsafe-inline'", ["csp-unsafe-inline-style"]),
    # inherited from default-src, with no script-src or style-src in sight
    ("Content-Security-Policy", "default-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'", ["csp-unsafe-inline", "csp-unsafe-inline-style"]),
    # 'strict-dynamic' makes the allowlist and 'unsafe-inline' inert, but only
    # for script: it has no meaning in a style list.
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'strict-dynamic' 'unsafe-inline' https:", []),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; style-src 'strict-dynamic' 'unsafe-inline'", ["csp-unsafe-inline-style"]),
    # unquoted, nonce-abc is a host source and silences nothing
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src nonce-abc 'unsafe-inline'", ["csp-unsafe-inline", "csp-invalid-keyword"]),
    # Syntax defects: a policy that does not say what it appears to say. A
    # browser reads it, discards the broken part, and enforces the rest without
    # complaint, so these survive review precisely because the header looks right.
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'self' object-src 'none'", ["csp-missing-semicolon"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src self", ["csp-invalid-keyword"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'unsafe-inlien'", ["csp-invalid-keyword"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; scritp-src 'self'", ["csp-unknown-directive"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; reflected-xss block", ["csp-deprecated-directive"]),
    # ...but directives that take bare tokens of their own must not be mistaken
    # for source lists with forgotten quotes
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; sandbox allow-scripts", []),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; trusted-types 'none'", []),
    # A bare scheme where script comes from admits every host reachable over it
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src https:", ["csp-plain-scheme"]),
    # ...unless 'strict-dynamic' is there to make the allowlist inert, which is
    # the documented fallback for browsers that do not support it
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'nonce-r4nd0mV4lue=' 'strict-dynamic' https:", []),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src http://cdn.example.com", ["csp-http-source"]),
    # a development entry that reached production
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 127.0.0.1:*", ["csp-ip-source"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'nonce-abc'", ["csp-nonce-weak"]),
    ("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; script-src 'nonce-sh0rt!!'", ["csp-invalid-nonce-hash"]),  # outside base64: dropped, not weak
    # Strict-Transport-Security
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains", []),
    ("Strict-Transport-Security", "includeSubDomains", ["hsts-malformed"]),
    ("Strict-Transport-Security", "max-age=abc", ["hsts-malformed"]),
    ("Strict-Transport-Security", "max-age=0; includeSubDomains", ["hsts-max-age-zero"]),
    ("Strict-Transport-Security", "max-age=31536000", ["hsts-no-include-subdomains"]),
    # Regression: the old substring test read this as max-age=0
    ("Strict-Transport-Security", "max-age=086400; includeSubDomains", ["hsts-max-age-short"]),
    # preload is a submission to a list with entry requirements: below one year,
    # or without includeSubDomains, the domain is not accepted and the token does
    # nothing while the operator believes otherwise.
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload", []),
    # exactly on the floor: long enough to stick, still short of preload's year
    ("Strict-Transport-Security", "max-age=15552000; preload", ["hsts-no-include-subdomains", "hsts-preload-ineffective"]),
    ("Strict-Transport-Security", "max-age=31536000; preload", ["hsts-no-include-subdomains", "hsts-preload-ineffective"]),
    ("Strict-Transport-Security", "max-age=15768000; includeSubDomains; preload", ["hsts-preload-ineffective"]),
    # X-Frame-Options
    ("X-Frame-Options", "DENY", []),
    ("X-Frame-Options", "sameorigin", []),
    ("X-Frame-Options", "ALLOW-FROM https://example.com", ["xfo-allow-from"]),
    ("X-Frame-Options", "ALLOWALL", ["xfo-invalid"]),
    # X-Content-Type-Options -- not checked at all before this backport
    ("X-Content-Type-Options", "nosniff", []),
    ("X-Content-Type-Options", "sniff", ["xcto-invalid"]),
    # Referrer-Policy
    ("Referrer-Policy", "no-referrer", []),
    ("Referrer-Policy", "strict-origin-when-cross-origin", []),
    ("Referrer-Policy", "unsafe-url", ["rp-unsafe-url"]),
    # weaker than the browser default (strict-origin-when-cross-origin)
    ("Referrer-Policy", "no-referrer-when-downgrade", ["rp-no-referrer-when-downgrade"]),
    ("Referrer-Policy", "strict-origin-when-cross-origin, no-referrer-when-downgrade", ["rp-no-referrer-when-downgrade"]),
    # a fallback list: the last recognised token is the one that applies
    ("Referrer-Policy", "no-referrer-when-downgrade, strict-origin-when-cross-origin", []),
    # an origin is not a URL
    ("Referrer-Policy", "origin", []),
    ("Referrer-Policy", "origin-when-cross-origin", []),
    ("Referrer-Policy", "nonsense", ["rp-invalid"]),
    # the list is a fallback chain: the last recognised token is the one that
    # applies, so an old spelling may lead and a modern policy follow
    ("Referrer-Policy", "no-referrer, unsafe-url", ["rp-unsafe-url"]),
    ("Referrer-Policy", "unsafe-url, strict-origin-when-cross-origin", []),
    ("Referrer-Policy", "strict-origin, bogus", []),
    ("Referrer-Policy", "", ["rp-invalid"]),
    ("Referrer-Policy", "bogus,", ["rp-invalid"]),
    # Permissions-Policy
    ("Permissions-Policy", "geolocation=(), camera=(self)", []),
    ("Permissions-Policy", 'camera=(self "https://example.com")', []),
    ("Permissions-Policy", "geolocation 'self'; camera 'none'", ["pp-legacy-syntax"]),
    # `camera` with no `=` is a Boolean member, which Blink's process_item()
    # turns into an EMPTY allowlist (with a console warning): a valid header
    # that disables camera, not a dropped one. Second review, Important 2.
    ("Permissions-Policy", "geolocation=(self), camera", []),
    ("Permissions-Policy", "geolocation=(self), camera=", ["pp-invalid"]),
    ("Permissions-Policy", "geolocation=*", ["pp-wildcard"]),
    ("Permissions-Policy", "fullscreen=(*)", ["pp-wildcard"]),
    ("Permissions-Policy", "", ["pp-empty"]),
    # Cross-origin trio
    ("Cross-Origin-Opener-Policy", "same-origin", []),
    ("Cross-Origin-Opener-Policy", "unsafe-none", ["coop-unsafe-none"]),
    # noopener-allow-popups severs the document's own opener while letting it
    # open popups that keep theirs -- protective, just not isolating
    # ...but not every browser recognises it (BCD: Firefox false), and one that
    # does not falls back to unsafe-none -- so it is reported, at note
    ("Cross-Origin-Opener-Policy", "noopener-allow-popups", ["coop-partial-support"]),
    ("Cross-Origin-Embedder-Policy", "require-corp", []),
    ("Cross-Origin-Embedder-Policy", "nonsense", ["coep-invalid"]),
    ("Cross-Origin-Embedder-Policy", "unsafe-none", ["coep-unsafe-none"]),
    ("Cross-Origin-Resource-Policy", "same-origin", []),
    ("Cross-Origin-Resource-Policy", "cross-origin", ["corp-cross-origin"]),
    ("Cross-Origin-Resource-Policy", "nonsense", ["corp-invalid"]),
    # all three are structured field items: the report-to parameter the HTML
    # standard's reporting integration adds does not change the policy
    ("Cross-Origin-Opener-Policy", 'same-origin; report-to="coop"', []),
    ("Cross-Origin-Embedder-Policy", 'require-corp; report-to="coep"', []),
    ("Cross-Origin-Resource-Policy", 'same-origin; report-to="corp"', []),
    ("Cross-Origin-Opener-Policy", 'unsafe-none; report-to="coop"', ["coop-unsafe-none"]),
    # CORS: the header carries one origin or the wildcard, and nothing else
    ("Access-Control-Allow-Origin", "https://example.test", []),
    ("Access-Control-Allow-Origin", "null", ["acao-null"]),
    ("Access-Control-Allow-Origin", "https://a.test https://b.test", ["acao-multiple-origins"]),
    ("Access-Control-Allow-Origin", "https://a.test, https://b.test", ["acao-multiple-origins"]),
    ("Access-Control-Allow-Origin", "*", ["acao-wildcard"]),
    # All three engines compare this header byte-for-byte against the request's
    # serialized origin -- Chromium `*allow_origin_header != origin.Serialize()`,
    # Firefox `!allowedOriginHeader.Equals(origin)`, WebKit
    # `accessControlOriginString != securityOriginString`. So a value that is
    # not a serialized origin matches nothing, ever, and the CORS the operator
    # configured is simply not happening.
    ("Access-Control-Allow-Origin", "https://*.example.test", ["acao-invalid-origin"]),
    ("Access-Control-Allow-Origin", "*.example.test", ["acao-invalid-origin"]),
    ("Access-Control-Allow-Origin", "example.test", ["acao-invalid-origin"]),
    # a serialized origin has no path -- not even the bare slash a copy-paste
    # from the address bar leaves behind
    ("Access-Control-Allow-Origin", "https://example.test/", ["acao-invalid-origin"]),
    ("Access-Control-Allow-Origin", "https://example.test/api", ["acao-invalid-origin"]),
    ("Access-Control-Allow-Origin", "https://example.test?x=1", ["acao-invalid-origin"]),
    ("Access-Control-Allow-Origin", "https://example.test#f", ["acao-invalid-origin"]),
    ("Access-Control-Allow-Origin", "https://user@example.test", ["acao-invalid-origin"]),
    # the request's origin is always serialized lower-case, and no engine folds
    # case before comparing, so a capitalised one can never match either
    ("Access-Control-Allow-Origin", "https://Example.test", ["acao-invalid-origin"]),
    ("Access-Control-Allow-Origin", "HTTPS://example.test", ["acao-invalid-origin"]),
    # ...and the shapes that are valid serialized origins must stay silent
    ("Access-Control-Allow-Origin", "https://example.test:8443", []),
    ("Access-Control-Allow-Origin", "http://localhost:3000", []),
    ("Access-Control-Allow-Origin", "moz-extension://a1b2c3", []),
    # Access-Control-Allow-Credentials is compared with the byte string `true`
    # and nothing else -- Fetch's CORS check step 6, "If credentials is `true`,
    # then return success". So a value that only looks like it says yes says no,
    # and the credentialed request the operator meant to allow is blocked.
    ("Access-Control-Allow-Credentials", "true", []),
    ("Access-Control-Allow-Credentials", "True", ["acac-ineffective"]),
    ("Access-Control-Allow-Credentials", "TRUE", ["acac-ineffective"]),
    # ...but a value that does not mean yes at all is not a mistake: the header
    # then means exactly what its absence means, which is what the author asked
    # for. Only a near miss of `true` says the intent was thwarted.
    ("Access-Control-Allow-Credentials", "false", []),
    ("Access-Control-Allow-Credentials", "0", []),
    # Access-Control-Allow-Methods. CONNECT, TRACE and TRACK are Fetch's
    # forbidden methods, matched case-insensitively -- Chromium
    # `IsForbiddenMethod` (cors.cc:484, and its unit test asserts `CoNnEcT`),
    # Firefox FetchUtil.cpp:38. No browser will ever send one, so allowing one
    # grants nothing at all.
    ("Access-Control-Allow-Methods", "GET, POST", []),
    ("Access-Control-Allow-Methods", "*", []),
    ("Access-Control-Allow-Methods", "GET, PUT, DELETE, PATCH", []),
    ("Access-Control-Allow-Methods", "GET, TRACE", ["acam-forbidden-method"]),
    ("Access-Control-Allow-Methods", "CONNECT", ["acam-forbidden-method"]),
    ("Access-Control-Allow-Methods", "track", ["acam-forbidden-method"]),
    ("Access-Control-Allow-Methods", "GET, Trace, connect", ["acam-forbidden-method"]),
    # Access-Control-Max-Age is delta-seconds. A value that is not an integer is
    # honoured by neither engine: Chromium falls back to its five-second default
    # (`preflight_result.cc:61`), Firefox declines to cache the preflight at all
    # (`nsCORSListenerProxy.cpp:1399`). Either way the interval asked for is not
    # the interval used.
    ("Access-Control-Max-Age", "600", []),
    ("Access-Control-Max-Age", "0", []),
    # -1 is not a mistake. Both engines read it as "do not cache this preflight"
    # -- Chromium returns an empty TimeDelta with the comment "Negative value
    # doesn't make sense - use 0 instead, to represent that the entry cannot be
    # cached", Firefox stops at the sign and caches nothing. It is a deliberate
    # configuration and reporting it would contradict a working one.
    ("Access-Control-Max-Age", "-1", []),
    # nor is an excessive value: it is silently clamped, to 7200 in Chromium and
    # 86400 in Firefox, so the operator loses nothing they were ever going to get
    ("Access-Control-Max-Age", "31536000", []),
    ("Access-Control-Max-Age", "forever", ["acma-invalid"]),
    ("Access-Control-Max-Age", "600s", ["acma-invalid"]),
    ("Access-Control-Max-Age", "", ["acma-invalid"]),
    # Python reads Arabic-Indic digits as a number and both engines do not:
    # int("٦٠٠") is 600, while Chromium's StringToInt64 rejects it and
    # Firefox stops at the first character outside 0-9. The analyser has to
    # answer as the browsers do, so this is invalid however well it parses here.
    ("Access-Control-Max-Age", "٦٠٠", ["acma-invalid"]),
    # Content-Type. Only the charset parameter is decidable from a header that
    # describes a body nobody here sees, and only for markup a browser parses.
    ("Content-Type", "text/html; charset=UTF-8", []),
    ("Content-Type", "text/html;charset=utf-8", []),
    ("Content-Type", 'text/html; charset="utf-8"', []),
    # the media type and the parameter name are both case-insensitive
    ("Content-Type", "Text/HTML; CharSet=UTF-8", []),
    ("Content-Type", "text/html", ["ct-no-charset"]),
    ("Content-Type", "text/html; boundary=x", ["ct-no-charset"]),
    # present but empty declares nothing
    ("Content-Type", "text/html; charset=", ["ct-no-charset"]),
    # JSON is UTF-8 by definition and plain text is never parsed as markup
    ("Content-Type", "application/json", []),
    ("Content-Type", "text/plain", []),
    ("Content-Type", "image/png", []),
    # Clear-Site-Data. The types are quoted strings and the quotes are load
    # bearing: Chromium splits the header on commas, trims, and compares each
    # token against a constant that includes them (net/url_request/
    # clear_site_data.cc), so an unquoted type matches nothing and is dropped
    # without complaint. A logout sending it clears nothing.
    ("Clear-Site-Data", '"cache", "cookies", "storage"', []),
    ("Clear-Site-Data", '"*"', []),
    ("Clear-Site-Data", '"cookies"', []),
    # whitespace around a member is trimmed, and quoting is all that matters
    ("Clear-Site-Data", '  "cookies" ,"storage"  ', []),
    ("Clear-Site-Data", "cookies", ["csd-unquoted"]),
    ("Clear-Site-Data", "cache, cookies, storage", ["csd-unquoted"]),
    ("Clear-Site-Data", "*", ["csd-unquoted"]),
    # one quoted member is enough to keep the header working, so the unquoted
    # one beside it is a partial defect rather than a dead header
    ("Clear-Site-Data", '"cookies", storage', ["csd-unquoted"]),
    # spec-defined but unimplemented is not the same as misspelled: Chromium
    # has no executionContexts, and the spec has no storag
    ("Clear-Site-Data", '"executionContexts"', []),
    ("Clear-Site-Data", '"storag"', ["csd-unknown-type"]),
    ("Clear-Site-Data", '"cookies", "storag"', ["csd-unknown-type"]),
    # the comparison is byte-for-byte, so the camelCase spellings are the only
    # ones that work and a plausible-looking "Cookies" clears nothing
    ("Clear-Site-Data", '"Cookies"', ["csd-unknown-type"]),
    ("Clear-Site-Data", '"clienthints"', ["csd-unknown-type"]),
    # both defects at once come out worst-first
    ("Clear-Site-Data", '"storag", cookies', ["csd-unquoted", "csd-unknown-type"]),
    # the bucket form Chromium accepts, and the empty header that says nothing
    ("Clear-Site-Data", '"storage:inbox"', []),
    ("Clear-Site-Data", "", ["csd-empty"]),
    ("Clear-Site-Data", "   ", ["csd-empty"]),
    # Integrity-Policy. A structured field dictionary whose members are inner
    # lists of tokens, and every case below is pinned by the cross-browser test
    # suite (wpt/subresource-integrity/integrity-policy/parsing.html), which is
    # worth more than the prose: several spellings that look right parse to
    # nothing and enforce nothing.
    ("Integrity-Policy", "blocked-destinations=(script)", []),
    ("Integrity-Policy", "blocked-destinations=(script), sources=(inline)", []),
    ("Integrity-Policy", "blocked-destinations=(script), endpoints=(ip-endpoint)", []),
    # inner list items are separated by spaces; the comma habit from CSP and
    # Permissions-Policy produces a header that parses to nothing
    ("Integrity-Policy", "blocked-destinations=(script,style)", ["ip-invalid"]),
    # ...as does a bare token, a quoted string, or an unclosed list
    ("Integrity-Policy", "blocked-destinations=script", ["ip-invalid"]),
    ("Integrity-Policy", 'blocked-destinations=("script")', ["ip-invalid"]),
    ("Integrity-Policy", "blocked-destinations=('script')", ["ip-invalid"]),
    ("Integrity-Policy", "blocked-destinations=(script", ["ip-invalid"]),
    ("Integrity-Policy", "blocked-destinations=(script), sources=(invalid", ["ip-invalid"]),
    # parses, but nothing is left that any browser acts on
    ("Integrity-Policy", "", ["ip-no-blocked-destinations"]),
    ("Integrity-Policy", "endpoints=(e)", ["ip-no-blocked-destinations"]),
    ("Integrity-Policy", "blocked-destinations=()", ["ip-no-blocked-destinations"]),
    ("Integrity-Policy", "blocked-destinations=(scripts)", ["ip-no-blocked-destinations"]),
    # style is in the specification and in no engine, so alone it blocks nothing
    ("Integrity-Policy", "blocked-destinations=(style)", ["ip-no-blocked-destinations"]),
    # ...but beside a destination that works it costs nothing; script still blocks
    ("Integrity-Policy", "blocked-destinations=(script style)", ["ip-style-unsupported"]),
    ("Integrity-Policy", "blocked-destinations=(script scripts)", ["ip-unknown-destination"]),
    # The trap. `sources` defaults to (inline) when absent, but once present it
    # must say so: the browser appends inline only if the list is missing or
    # already contains it, so a sources that omits it leaves nothing enforcing
    # while blocked-destinations is spelled perfectly.
    ("Integrity-Policy", "blocked-destinations=(script), sources=(telepathy)", ["ip-sources-without-inline"]),
    ("Integrity-Policy", "blocked-destinations=(script), sources=()", ["ip-sources-without-inline"]),
    # an extra token beside inline is ignored and costs nothing
    ("Integrity-Policy", "blocked-destinations=(script), sources=(inline telepathy)", []),
    # Deprecated headers
    ("Expect-CT", "max-age=86400, enforce", ["ect-deprecated"]),
    # Never standardised rather than withdrawn: OWASP's own browser testing
    # found DNS prefetching is a Chromium behaviour and that only Chrome acts
    # on the header at all, so it is a Chrome-only measure, not a policy.
    ("X-DNS-Prefetch-Control", "off", ["xdpc-nonstandard"]),
    ("X-DNS-Prefetch-Control", "on", ["xdpc-nonstandard"]),
    # Superseded, not dead: Chromium still enforces Feature-Policy, so a page
    # sending only this one is protected there and nowhere else
    ("Feature-Policy", "geolocation 'none'", ["fp-deprecated"]),
    ("Feature-Policy", "geolocation *", ["fp-deprecated", "fp-wildcard"]),
    ("Feature-Policy", "", ["fp-deprecated", "fp-empty"]),
    # every browser removed key pinning, so the pins bind nothing
    ("Public-Key-Pins", 'max-age=5184000; pin-sha256="abc="', ["hpkp-deprecated"]),
    # IE-only, and IE is retired: the values carry nothing worth parsing
    ("P3P", 'CP="CAO PSA OUR"', ["p3p-deprecated"]),
    ("P3P", 'CP="This is not a P3P policy!"', ["p3p-deprecated"]),
    ("X-Download-Options", "noopen", ["xdo-deprecated"]),
    ("Public-Key-Pins-Report-Only", 'pin-sha256="abc="', ["hpkp-ro-deprecated"]),
    # RFC 6265 deprecated the header outright and no engine parses it, so the
    # cookie inside decides nothing: the spec's own example and a garbage value
    # earn exactly the same note.
    ("Set-Cookie2", 'Customer="WILE_E_COYOTE"; Version="1"; Path="/acme"', ["sc2-deprecated"]),
    ("Set-Cookie2", "not a cookie at all", ["sc2-deprecated"]),
    # the vendor-prefixed CSP spellings, unread since Firefox 23 / Chrome 25
    ("X-Content-Security-Policy", "default-src 'self'", ["xcsp-deprecated"]),
    ("X-WebKit-CSP", "default-src 'self'", ["xwkcsp-deprecated"]),
    ("X-Permitted-Cross-Domain-Policies", "none", ["xpcdp-deprecated"]),
    ("X-Permitted-Cross-Domain-Policies", "none-this-response", ["xpcdp-deprecated"]),
    ("X-Permitted-Cross-Domain-Policies", "all", ["xpcdp-all"]),
    ("X-Permitted-Cross-Domain-Policies", "master-only", ["xpcdp-policy-file"]),
    ("X-Permitted-Cross-Domain-Policies", "nonsense", ["xpcdp-invalid"]),
    ("X-XSS-Protection", "0", ["xxp-deprecated"]),
    ("X-XSS-Protection", "1", ["xxp-enabled"]),
    ("X-XSS-Protection", "1; mode=block", ["xxp-blocked"]),
    ("X-XSS-Protection", "2", ["xxp-invalid"]),
]


@pytest.mark.parametrize("name,value,expected", ANALYZER_CASES)
def test_analyze_returns_expected_codes(name, value, expected):
    assert [f.code for f in response._analyze_header(name, value)] == expected


def test_analyze_ignores_unknown_headers():
    assert response._analyze_header("X-Whatever", "anything") == []


def test_analyze_ignores_none_values():
    assert response._analyze_header("X-Frame-Options", None) == []


def test_inline_findings_name_the_directive_actually_consulted():
    """The offending list may be spelled under a directive the operator never
    wrote, so pointing at script-src when the sources came from default-src
    sends them looking for something that is not there."""
    inherited = response._analyze_header(
        "Content-Security-Policy", "default-src 'unsafe-inline'; base-uri 'none'"
    )
    finding = next(f for f in inherited if f.code == "csp-unsafe-inline")
    assert finding.data == {"directives": ["default-src"]}
    assert "in default-src" in headers.describe(finding)

    overridden = response._analyze_header(
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; script-src-elem 'unsafe-inline'",
    )
    finding = next(f for f in overridden if f.code == "csp-unsafe-inline")
    assert finding.data == {"directives": ["script-src-elem"]}
    assert "in script-src-elem" in headers.describe(finding)


def test_preload_message_reads_cleanly_when_both_requirements_are_unmet():
    finding = next(
        f
        for f in response._analyze_header("Strict-Transport-Security", "max-age=300; preload")
        if f.code == "hsts-preload-ineffective"
    )
    assert finding.data["unmet"] == ["include-subdomains", "max-age"]
    assert "requires includeSubDomains and a max-age of at least" in headers.describe(
        finding
    )


def test_findings_name_their_header():
    findings = response._analyze_header("Strict-Transport-Security", "max-age=1")
    assert all(f.header == "Strict-Transport-Security" for f in findings)
    assert all(headers.describe(f) for f in findings)


# ---------------------------------------------------------------------------
# Cross-header suppression
# ---------------------------------------------------------------------------
# X-Frame-Options and the CSP frame-ancestors directive govern the same thing,
# so one gap must not be reported twice. Only an effective header suppresses.

SAFE_CSP = "default-src 'none'; base-uri 'none'"


def framing_codes(present):
    codes = [f.code for f in headers.analyze(_ex(present))]
    return sorted(c for c in codes if "frame" in c or c.startswith("xfo"))


def test_valid_xfo_suppresses_the_csp_frame_ancestors_finding():
    assert framing_codes({"content-security-policy": SAFE_CSP, "x-frame-options": "DENY"}) == []


def test_invalid_xfo_suppresses_nothing():
    codes = framing_codes({"content-security-policy": SAFE_CSP, "x-frame-options": "ALLOWALL"})
    assert codes == ["csp-no-frame-ancestors", "xfo-invalid"]


def test_allow_from_suppresses_nothing():
    codes = framing_codes({"content-security-policy": SAFE_CSP, "x-frame-options": "ALLOW-FROM https://a.com"})
    assert codes == ["csp-no-frame-ancestors", "xfo-allow-from"]


def test_frame_ancestors_suppresses_the_missing_xfo_finding():
    assert framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors 'none'"}) == []


def test_wildcard_frame_ancestors_suppresses_nothing():
    # frame-ancestors * permits exactly what its absence permits
    codes = framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors *"})
    assert codes == ["csp-frame-ancestors-wildcard", "xfo-missing"]


def test_frame_ancestors_switches_off_an_allow_from_xfo():
    # Both engines stop reading X-Frame-Options once an enforcing policy
    # carries frame-ancestors, whatever its value -- * included.
    codes = framing_codes(
        {"content-security-policy": SAFE_CSP + "; frame-ancestors *", "x-frame-options": "ALLOW-FROM https://a.com"}
    )
    assert codes == ["csp-frame-ancestors-wildcard"]  # XFO is present, so xfo-missing cannot fire


def test_frame_ancestors_switches_off_an_invalid_xfo():
    codes = framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors 'none'", "x-frame-options": "ALLOWALL"})
    assert codes == []


def test_an_empty_frame_ancestors_still_switches_xfo_off():
    codes = framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors", "x-frame-options": "ALLOWALL"})
    assert codes == []


def test_a_report_only_frame_ancestors_switches_nothing_off():
    codes = framing_codes(
        {
            "content-security-policy": SAFE_CSP,
            "content-security-policy-report-only": "frame-ancestors 'none'",
            "x-frame-options": "ALLOW-FROM https://a.com",
        }
    )
    assert "xfo-allow-from" in codes


def test_the_wildcard_frame_ancestors_sentence_says_xfo_no_longer_helps():
    sentence = headers.MESSAGES["csp-frame-ancestors-wildcard"]
    assert "exactly as if the directive were absent" not in sentence
    assert "X-Frame-Options" in sentence


def test_an_absent_referrer_policy_is_the_browser_default():
    # All three engines default to strict-origin-when-cross-origin, so absence
    # is not a gap; a value weaker than that default is.
    assert headers.FINDING_SEVERITY["rp-missing"] == "note"
    assert headers.FINDING_SEVERITY["rp-no-referrer-when-downgrade"] == "warning"


def test_referrer_sentences_do_not_claim_every_engine_leaks_every_request():
    # One engine trims these policies on subresource requests (and in private
    # browsing on navigation too), so the sentence must not say "every
    # browser" -- and, by the wording rule, must not say which one either:
    # test_no_report_sentence_names_a_browser covers that half.
    for code in ("rp-unsafe-url", "rp-no-referrer-when-downgrade"):
        assert "third-party" not in headers.MESSAGES[code]
        assert "every browser" not in headers.MESSAGES[code]
        assert "some browsers" in headers.MESSAGES[code]


@pytest.mark.parametrize(
    "source,expected",
    [
        ("*", "*"),
        ("*:443", "*"),
        ("*:*", "*"),
        ("*:", None),  # an empty port: both engines drop the source
        ("*:\u00b2", None),  # a non-ASCII digit is not a port
        ("*/", "*"),  # a path of / restricts nothing
        ("https://*/", "https"),
        ("https://*:443/", "https"),
        ("https://*", "https"),
        ("HTTPS://*", "https"),
        ("http://*:*", "http"),
        ("https://*:8443", "https"),
        ("chrome-extension://*", None),
        ("data://*", None),
        ("https://*/static/", None),
        ("*/static/", None),
        ("*.example.com", None),
        ("https://*.example.com", None),
        ("'self'", None),
        ("https:", None),
        ("'*'", None),
    ],
)
def test_wildcard_host_spellings(source, expected):
    assert csp._wildcard_host(source) == expected


def test_https_wildcard_and_https_scheme_are_one_claim_across_policies():
    findings = csp._analyze_csp_all([CLEAN_CSP + "; script-src https:", CLEAN_CSP + "; script-src https://*"])
    assert [f.code for f in findings] == ["csp-plain-scheme"]
    assert {entry["directive"] for entry in findings[0].data["schemes"]} == {"script-src"}


@pytest.mark.parametrize("other", ["script-src https:", "script-src https://*"])
def test_self_beside_either_spelling_reports_nothing(other):
    assert csp._analyze_csp_all([CLEAN_CSP + "; " + other, CLEAN_CSP + "; script-src 'self'"]) == []


def test_a_plain_scheme_entry_quotes_the_source_as_written():
    (finding,) = csp._analyze_csp(CLEAN_CSP + "; script-src HTTPS://* https:")
    assert finding.data["schemes"] == [
        {"directive": "script-src", "scheme": "https:", "source": "HTTPS://*"},
        {"directive": "script-src", "scheme": "https:", "source": "https:"},
    ]
    assert "HTTPS://* in script-src" in headers.describe(finding)


def test_a_wildcard_frame_ancestors_names_its_sources():
    (finding,) = csp._analyze_csp("default-src 'none'; base-uri 'none'; frame-ancestors 'self' https://*")
    assert finding.data == {"sources": ["https://*"]}
    assert "frame-ancestors to https://*" in headers.describe(finding)


@pytest.mark.parametrize(
    "policy,phrase",
    [
        ("default-src *; base-uri 'none'; frame-ancestors 'none'", "any origin"),
        ("default-src 'none'; frame-ancestors 'none'; base-uri *", "<base>"),
    ],
)
def test_the_wildcard_sentence_fits_the_directive(policy, phrase):
    (finding,) = csp._analyze_csp(policy)
    assert phrase in headers.describe(finding)


def test_a_wildcard_base_uri_is_not_described_as_loading_content():
    (finding,) = csp._analyze_csp("default-src 'none'; frame-ancestors 'none'; base-uri *")
    assert "content from" not in headers.describe(finding)


def test_a_scheme_wildcard_frame_ancestors_earns_no_xfo_suppression():
    codes = framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors https://*"})
    assert codes == ["csp-frame-ancestors-wildcard", "xfo-missing"]


def test_a_specific_frame_ancestors_does_neither():
    codes = framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors https://example.com"})
    assert codes == []


UNSAFE_INLINE = CLEAN_CSP + "; script-src 'self' 'unsafe-inline' "


@pytest.mark.parametrize(
    "source,fault",
    [
        ("'nonce-'", "empty"),
        ("'nonce-ab!cd'", "character"),
        ("'sha256-'", "empty"),
        ("'sha256-ab!cd'", "character"),
        ("'nonce-abc", "unterminated"),
        ("'nonce-ab=cd'", "padding"),
        ("'nonce-abc==='", "padding"),
        ("'sha256-abcde'", "length"),
        ("'sha256-ab+_'", "alphabet"),
        ("'NONCE-r4nd0mV4lue='", None),
        ("'SHA256-" + "A" * 43 + "='", None),
        ("'sha256-" + "A" * 27 + "='", None),  # wrong length for sha256, decodable: not malformed
        ("'nonce-ab+_cd'", None),  # a nonce is a token; mixing alphabets is fine
        ("'self'", None),
        ("'sha1-abc='", None),  # not a nonce or hash here; csp-invalid-keyword has it
        ("nonce-abc", None),  # unquoted: a host source, csp-invalid-keyword has it
    ],
)
def test_nonce_hash_faults(source, fault):
    assert csp._nonce_hash_fault(source) == fault


@pytest.mark.parametrize(
    "source,level",
    [
        ("'nonce-'", "error"),
        ("'nonce-ab!cd'", "error"),
        ("'sha256-'", "error"),
        ("'sha256-ab!cd'", "error"),
        ("'nonce-abcdefgh", "error"),
        ("'nonce-ab=cd'", "warning"),
        ("'sha256-abcde'", "warning"),
        ("'sha256-ab+_'", "warning"),
    ],
)
def test_a_dropped_nonce_or_hash_leaves_unsafe_inline_live(source, level):
    findings = {f.code: f for f in csp._analyze_csp(UNSAFE_INLINE + source)}
    assert "csp-unsafe-inline" in findings
    assert headers.level_of(findings["csp-invalid-nonce-hash"]) == level
    assert "csp-nonce-weak" not in findings  # absent, not weak


def test_an_invalid_nonce_hash_names_each_source_and_its_fault():
    (finding,) = [
        f for f in csp._analyze_csp(UNSAFE_INLINE + "'sha256-abcde' 'nonce-'") if f.code == "csp-invalid-nonce-hash"
    ]
    assert finding.data == {
        "sources": [{"source": "'nonce-'", "fault": "empty"}, {"source": "'sha256-abcde'", "fault": "length"}]
    }
    assert finding.level == "error"  # one unreadable source is enough
    assert "'nonce-' (empty)" in headers.describe(finding)


def test_a_wrong_length_digest_still_excuses_unsafe_inline():
    codes = [f.code for f in csp._analyze_csp(UNSAFE_INLINE + "'sha256-" + "A" * 27 + "='")]
    assert "csp-unsafe-inline" not in codes
    assert "csp-invalid-nonce-hash" not in codes


def test_a_short_honoured_nonce_is_still_weak():
    codes = [f.code for f in csp._analyze_csp(UNSAFE_INLINE + "'nonce-abc'")]
    assert "csp-nonce-weak" in codes
    assert "csp-invalid-nonce-hash" not in codes


def test_an_invalid_nonce_hash_is_a_syntax_defect_of_any_policy():
    findings = csp._analyze_csp_all([UNSAFE_INLINE + "'nonce-'", CLEAN_CSP + "; script-src 'self'"])
    assert "csp-invalid-nonce-hash" in [f.code for f in findings]


def test_neither_header_reports_the_missing_one():
    assert framing_codes({}) == ["xfo-missing"]


# ---------------------------------------------------------------------------
# Missing headers, and the secure flag
# ---------------------------------------------------------------------------


def test_every_security_header_is_reported_missing_when_none_are_present():
    # COEP is the exception: it buys cross-origin isolation only alongside a COOP
    # of same-origin, so on a response that asks for no isolation its absence is
    # the ordinary state of the web rather than a gap. It is still listed in the
    # caller's `missing` inventory -- that is a fact -- it just earns no finding.
    codes = {f.code for f in headers.analyze(_ex({}))}
    assert codes == {"csp-missing", "coop-missing", "corp-missing",
                     "pp-missing", "rp-missing", "hsts-missing", "xcto-missing", "xfo-missing"}


def test_coep_is_reported_missing_once_coop_asks_for_isolation():
    codes = {f.code for f in headers.analyze(_ex({"cross-origin-opener-policy": "same-origin"}))}
    assert "coep-missing" in codes


def test_hsts_is_not_reported_missing_on_a_plaintext_response():
    codes = {f.code for f in headers.analyze(_ex({}, url="http://example.com/"))}
    assert "hsts-missing" not in codes
    assert "csp-missing" in codes


def test_a_present_hsts_header_is_still_analyzed_on_a_plaintext_response():
    codes = [f.code for f in headers.analyze(_ex({"strict-transport-security": "max-age=0"}, url="http://example.com/"))]
    assert "hsts-max-age-zero" in codes


def test_a_finding_quotes_the_whole_value_it_was_sent():
    # the parameter is stripped to decide, not to report: the operator sent it
    finding, = response._analyze_header("Cross-Origin-Opener-Policy", 'unsafe-none; report-to="coop"')
    assert finding.data == {"value": 'unsafe-none; report-to="coop"'}
    assert 'unsafe-none; report-to="coop"' in headers.describe(finding)


def test_missing_findings_are_ordered_the_same_on_every_run():
    # the tables are tuples, not sets, so output does not depend on hash seeding
    once = [f.code for f in headers.analyze(_ex({}))]
    assert once == [f.code for f in headers.analyze(_ex({}))]
    assert once[0] == "csp-missing"


# ---------------------------------------------------------------------------
# Header name casing
# ---------------------------------------------------------------------------
# Header names are case-insensitive, so analyze() takes them in any casing:
# a caller that has not lowercased its response must not be told that the
# headers it sent are missing.


def test_analyze_accepts_any_casing():
    codes = [f.code for f in headers.analyze(_ex({
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": SAFE_CSP + "; frame-ancestors 'none'",
        "REFERRER-POLICY": "no-referrer",
    }))]
    assert "xfo-missing" not in codes
    assert "csp-missing" not in codes
    assert "rp-missing" not in codes
    # and the CSP it did analyze is the sound one, not a second, absent policy
    assert not [c for c in codes if c.startswith("csp-")]


def test_two_spellings_of_one_header_do_not_repeat_a_code():
    codes = [f.code for f in headers.analyze(_ex({
        "X-Frame-Options": "ALLOWALL",
        "x-frame-options": "ALLOWALL",
    }))]
    assert codes.count("xfo-invalid") == 1


def test_two_spellings_of_a_name_are_one_header_with_two_values():
    # Header names are case-insensitive, so this response repeated the header
    # rather than sending two. Both values are real and both are analyzed.
    codes = [f.code for f in headers.analyze(_ex({
        "X-Frame-Options": "DENY",
        "x-frame-options": "ALLOWALL",
    }))]
    assert "xfo-invalid" in codes
    assert "xfo-missing" not in codes
    # ...and the defect is named once, however many times it occurs
    assert codes.count("xfo-invalid") == 1


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------


def test_parse_csp_lowercases_directives_and_keeps_source_case():
    parsed = headers.parse_csp("Default-Src 'self' https://CDN.example.com/Path")
    assert parsed == {"default-src": ["'self'", "https://CDN.example.com/Path"]}


def test_parse_csp_keeps_the_first_of_a_repeated_directive():
    # CSP tells user agents to ignore repeats after the first
    assert headers.parse_csp("default-src 'self'; default-src *") == {"default-src": ["'self'"]}


def test_split_policies_reads_one_header_value_as_several_policies():
    # CSP3 defines the header value as a serialized-policy-list -- 1#serialized-policy
    # -- so a comma separates whole policies, not sources within one.
    assert headers.split_policies("default-src 'self', frame-ancestors 'none'") == [
        "default-src 'self'",
        "frame-ancestors 'none'",
    ]


def test_split_policies_returns_the_whole_value_when_there_is_no_comma():
    assert headers.split_policies("default-src 'self'; base-uri 'none'") == ["default-src 'self'; base-uri 'none'"]


def test_split_policies_ignores_empty_list_elements():
    # RFC 9110 5.6.1.2: "Empty elements do not contribute to the count of
    # elements present. A recipient MUST parse and ignore a reasonable number
    # of empty list elements."
    assert headers.split_policies("default-src 'self',, frame-ancestors 'none',") == [
        "default-src 'self'",
        "frame-ancestors 'none'",
    ]


def test_parse_permissions_policy_keeps_the_last_of_a_repeated_feature():
    # structured fields say the last member wins -- the opposite of CSP
    assert headers.parse_permissions_policy("geolocation=(self), geolocation=*") == {"geolocation": ["*"]}


def test_parse_feature_policy_reads_the_predecessor_syntax():
    # semicolons and space-separated allowlists, where the successor uses commas
    # and parentheses -- unquoted here so the two compare directly
    parsed = headers.parse_feature_policy("geolocation 'self' https://example.com; camera 'none'")
    assert parsed == {"geolocation": ["self", "https://example.com"], "camera": ["none"]}


def test_parse_permissions_policy_unwraps_allowlists():
    parsed = headers.parse_permissions_policy('camera=(self "https://example.com"), geolocation=()')
    assert parsed == {"camera": ["self", "https://example.com"], "geolocation": []}


# ---------------------------------------------------------------------------
# Taxonomy helpers
# ---------------------------------------------------------------------------

RESPONSE = {
    "server": "nginx/1.18",
    "cache-control": "no-store",
    "x-xss-protection": "0",
    "x-frame-options": "DENY",
}


def test_inventory_returns_canonical_names_and_values():
    found = headers.inventory(_ex(RESPONSE))
    assert found["information"] == {"Server": "nginx/1.18"}
    assert found["caching"] == {"Cache-Control": "no-store"}
    assert found["deprecated"] == {"X-XSS-Protection": "0"}
    assert found["security"] == {"X-Frame-Options": "DENY"}


def test_stack_fingerprinting_headers_are_inventoried():
    sample = {
        "x-generator": "Drupal 10 (https://www.drupal.org)",
        "x-runtime": "0.019382",
        "x-drupal-cache": "HIT",
        "$wsep": "",
        "x-powered-by": "PHP/8.2",
    }
    found = headers.inventory(_ex(sample))["information"]
    assert set(found) == {"$WSEP", "X-Drupal-Cache", "X-Generator", "X-Powered-By", "X-Runtime"}
    # inventoried, never judged: only a human can say whether a value is a leak
    assert response._analyze_header("X-Generator", "Drupal 10") == []


def test_mesh_and_tracing_headers_are_inventoried_too():
    # The table is the union with OWASP's headers_remove.json, which reaches
    # past version banners into service-mesh plumbing: correlation identifiers
    # that map the internals, and per-hop latencies that time them.
    sample = {
        "x-envoy-upstream-service-time": "12",
        "x-b3-traceid": "80f198ee56343ba8",
        "x-datadog-parent-id": "5678",
        "x-kong-upstream-latency": "3",
        "x-nextjs-matched-path": "/blog/[slug]",
        "x-dtagentid": "abc",
    }
    found = headers.inventory(_ex(sample))["information"]
    assert set(found) == {
        "X-B3-TraceId",
        "X-Datadog-Parent-Id",
        "X-Envoy-Upstream-Service-Time",
        "X-Kong-Upstream-Latency",
        "X-Nextjs-Matched-Path",
        "X-dtAgentId",
    }
    # still an inventory: a name on this table earns no finding by being there
    assert headers.analyze(_ex(sample)) == [
        f for f in headers.analyze(_ex({}))
    ]


def test_the_information_table_keeps_the_names_this_project_had():
    # The union is not a replacement: OWASP's list lacks these four, and
    # adopting theirs wholesale would have quietly dropped them.
    assert set(headers.INFORMATION_HEADERS) >= {
        "X-Drupal-Cache",
        "X-Drupal-Dynamic-Cache",
        "X-Rack-Cache",
        "X-Runtime",
    }


def test_x_dns_prefetch_control_is_inventoried_as_one_to_drop():
    # It sits in the deprecated table without a -deprecated code: never
    # standardised is not the same as withdrawn, and the note says which.
    assert "X-DNS-Prefetch-Control" in headers.DEPRECATED_HEADERS
    found = headers.inventory(_ex({"x-dns-prefetch-control": "off"}))["deprecated"]
    assert found == {"X-DNS-Prefetch-Control": "off"}


def test_set_cookie2_is_inventoried_as_deprecated_and_is_not_a_cookie():
    # The cookies table parses Set-Cookie and nothing else. A near-namesake no
    # browser stores must not slip into it, or the report claims a cookie the
    # client never kept -- and the two names are one character apart, which is
    # exactly the distinction CLAUDE.md's naming rule was learned on.
    found = headers.inventory(_ex({"set-cookie2": 'Customer="WILE_E_COYOTE"; Version="1"'}))
    assert found["deprecated"] == {"Set-Cookie2": 'Customer="WILE_E_COYOTE"; Version="1"'}
    assert found["cookies"] == []


def test_integrity_policy_is_never_reported_missing():
    # Enforcing it means every script and stylesheet must carry integrity
    # metadata, which is a deployment commitment rather than a switch.
    assert "Integrity-Policy" not in headers.SECURITY_HEADERS
    assert not [f for f in headers.analyze(_ex({})) if f.code.startswith("ip-")]


def test_an_empty_charset_parameter_declares_nothing():
    # _charset() promises the charset or None, and "charset=" is neither a
    # declaration nor an absence until it is made one. _analyze_ct only asks
    # whether it is truthy, so nothing else would notice the difference.
    assert response._charset("text/html; charset=") is None
    assert response._charset("text/html") is None
    assert response._charset('text/html; charset="utf-8"') == "utf-8"
    assert response._charset("text/html; CharSet=UTF-8") == "UTF-8"


def test_content_type_is_never_reported_missing():
    # analyze() sees no status line, and a 204 or 304 carries no
    # representation to describe, so absence decides nothing.
    assert "Content-Type" not in headers.SECURITY_HEADERS
    assert not [f for f in headers.analyze(_ex({})) if f.code.startswith("ct-")]


def test_clear_site_data_is_never_reported_missing():
    # It is what a logout endpoint sends, not something every response should
    # carry, so its absence is not a gap on any page.
    assert "Clear-Site-Data" not in headers.SECURITY_HEADERS
    assert not [f for f in headers.analyze(_ex({})) if f.code.startswith("csd-")]


def test_the_missing_inventory_is_a_fact_not_a_judgment():
    # HSTS is absent over plaintext and the inventory says so; the *finding* is
    # what secure=False suppresses. Deriving one from the other loses this.
    absent = headers.inventory(_ex({}))["missing"]
    assert "Strict-Transport-Security" in absent
    assert absent == list(headers.SECURITY_HEADERS)
    reported = {f.code for f in headers.analyze(_ex({}, url="http://example.com/"))}
    assert "hsts-missing" not in reported


def test_inventories_never_judge_what_they_list():
    # These two tables exist precisely because no finding can be made from
    # them: only a human can say whether a given banner is a leak.
    noisy = {n.lower(): "x" for n in headers.INFORMATION_HEADERS + headers.CACHE_HEADERS}
    assert {f.code for f in headers.analyze(_ex(noisy))} == {
        f.code for f in headers.analyze(_ex({}))
    }
    assert len(headers.inventory(_ex(noisy))["information"]) == len(headers.INFORMATION_HEADERS)


def test_the_inventory_has_a_cookies_table():
    present = {"Set-Cookie": ["sid=1; Secure", "lang=en"]}
    table = headers.inventory(_ex(present))["cookies"]
    assert [row["name"] for row in table] == ["sid", "lang"]
    assert table[0]["secure"] is True


def test_the_cookies_table_is_empty_when_the_response_sets_none():
    assert headers.inventory(_ex({}))["cookies"] == []


def test_the_cookies_table_keeps_both_of_a_repeated_name():
    present = {"Set-Cookie": ["sid=1; Path=/a", "sid=2; Path=/b"]}
    table = headers.inventory(_ex(present))["cookies"]
    assert [row["path"] for row in table] == ["/a", "/b"]


def test_the_header_tables_do_not_overlap():
    security = set(headers.SECURITY_HEADERS)
    assert not security & set(headers.DEPRECATED_HEADERS)
    assert not security & set(headers.INFORMATION_HEADERS)
    assert not security & set(headers.CACHE_HEADERS)


# ---------------------------------------------------------------------------
# Cross-origin isolation
# ---------------------------------------------------------------------------
# COOP and COEP only buy cross-origin isolation together, so neither is judged
# alone: COEP's absence is a gap only on a page whose COOP asks for isolation,
# and a COEP that opts in while COOP does not is paying for nothing. These cases
# cover verdicts no single header produces by itself.

SEEKS = {"cross-origin-opener-policy": "same-origin"}

ISOLATION_CASES = [
    # nothing set: the ordinary state of the web, so COEP is not a gap
    ({}, ["coop-missing", "corp-missing"]),
    # Only the absence is excused as the ordinary state of the web. A response
    # that actually sent unsafe-none said something, and is answered for it.
    ({"cross-origin-embedder-policy": "unsafe-none"}, ["coep-unsafe-none", "coop-missing", "corp-missing"]),
    # ...and the same for the CORP value that permits what no header permits
    ({"cross-origin-resource-policy": "cross-origin"}, ["coop-missing", "corp-cross-origin"]),
    # COOP asks for isolation, so now COEP's absence really is a gap
    (dict(SEEKS), ["coep-missing", "corp-missing"]),
    (dict(SEEKS, **{"cross-origin-embedder-policy": "unsafe-none"}), ["coep-unsafe-none", "corp-missing"]),
    # both halves present: isolated, nothing to say
    (dict(SEEKS, **{"cross-origin-embedder-policy": "require-corp"}), ["corp-missing"]),
    # COEP opts in but COOP does not back it: cost without the benefit
    ({"cross-origin-embedder-policy": "require-corp"}, ["coep-no-isolation", "coop-missing", "corp-missing"]),
    # same-origin-allow-popups keeps the opener relationship, so browsers do not
    # grant crossOriginIsolated for it
    (
        {"cross-origin-opener-policy": "same-origin-allow-popups",
         "cross-origin-embedder-policy": "credentialless"},
        ["coep-no-isolation", "corp-missing"],
    ),
    # the reporting integration's parameters must not change any of this -- the
    # groups are defined here so that the isolation verdict is what is under
    # test and not the reporting cross-check
    (
        {"cross-origin-opener-policy": 'same-origin; report-to="coop"',
         "cross-origin-embedder-policy": 'require-corp; report-to="coep"',
         "reporting-endpoints": 'coop="https://example.test/c", coep="https://example.test/e"'},
        ["corp-missing"],
    ),
    # a typo is still a typo: the operator meant to opt in and did not
    (dict(SEEKS, **{"cross-origin-embedder-policy": "require-corps"}), ["coep-invalid", "corp-missing"]),
]


def cross_origin_codes(present):
    return sorted(
        f.code for f in headers.analyze(_ex(present)) if f.code.startswith(("coep", "coop", "corp"))
    )


@pytest.mark.parametrize("present,expected", ISOLATION_CASES)
def test_cross_origin_isolation_is_judged_across_the_pair(present, expected):
    assert cross_origin_codes(present) == expected


def test_hardening_coop_adds_nothing_but_the_isolation_hint():
    # Moving from same-origin-allow-popups to the stronger same-origin must not
    # make the report worse. It does surface coep-missing -- the site is now one
    # header from isolation -- and the caller rates that as a hint, not a defect.
    weaker = set(cross_origin_codes({"cross-origin-opener-policy": "same-origin-allow-popups"}))
    stronger = set(cross_origin_codes({"cross-origin-opener-policy": "same-origin"}))
    assert stronger - weaker == {"coep-missing"}
    assert not weaker - stronger


def test_every_emittable_code_declares_a_header():
    assert _every_code_headers_can_emit() <= set(headers.CODE_HEADER)


def test_no_header_is_declared_for_a_code_that_cannot_be_emitted():
    assert set(headers.CODE_HEADER) <= _every_code_headers_can_emit()


def test_the_declared_header_is_the_header_the_finding_carries():
    """The upgrade over the old test.

    The old one asked only whether the corpus disagreed with itself. This asks
    whether the declared table matches what analysis actually emits, which is
    the failure a moved code would cause. Compared case-insensitively because
    duplicate-headers findings carry a lowercased name -- see the exemption
    below, which is about the *code*, not the casing.
    """
    for finding in _every_finding_headers_can_emit():
        if finding.code == "duplicate-headers":
            continue  # any header may repeat; the code names no single owner
        declared = headers.CODE_HEADER[finding.code]
        assert declared is not None, finding.code
        assert declared.lower() == finding.header.lower(), finding.code


def test_duplicate_headers_declares_no_header():
    # None rather than absence, so the table stays total over codes and the
    # two bijection tests above cannot pass by skipping it.
    assert "duplicate-headers" in headers.CODE_HEADER
    assert headers.CODE_HEADER["duplicate-headers"] is None


def test_a_response_never_emits_the_same_code_twice():
    worst = {
        "content-security-policy": "default-src *; script-src 'unsafe-inline' 'unsafe-eval' *; frame-ancestors *",
        "strict-transport-security": "max-age=100",
        "x-frame-options": "ALLOW-FROM https://a.com",
        "x-content-type-options": "sniff",
        "referrer-policy": "unsafe-url",
        "permissions-policy": "geolocation=*",
        "cross-origin-opener-policy": "unsafe-none",
        "cross-origin-embedder-policy": "nonsense",
        "cross-origin-resource-policy": "nonsense",
        "expect-ct": "max-age=1",
        "x-permitted-cross-domain-policies": "all",
        "x-xss-protection": "1",
    }
    codes = [f.code for f in headers.analyze(_ex(worst))]
    assert len(codes) == len(set(codes))


# ---------------------------------------------------------------------------
# HSTS preload membership
# ---------------------------------------------------------------------------
# Whether a domain is on the list is the one question a response cannot answer
# about itself, and the list is too large to carry here -- so this is checked
# only when the optional hstspreload package is installed, and silently skipped
# when it is not.

PRELOAD_CLAIM = {"strict-transport-security": "max-age=63072000; includeSubDomains; preload"}


class FakePreloadList:
    """Stand-in for the optional hstspreload package."""

    def __init__(self, *listed):
        self.listed = set(listed)

    def in_hsts_preload(self, host):
        return host in self.listed


def preload_codes(present, host, package):
    # host=None used to disable the check without an argument to omit; the
    # equivalent URL is one with no host for _host() to read back out.
    url = "https://%s/" % host if host else "https://"
    with mock.patch.object(hsts, "hstspreload", package):
        return [f.code for f in headers.analyze(_ex(present, url=url))]


def test_a_preload_claim_goes_unchecked_without_the_optional_package():
    # the dependency is optional, so its absence must be silent
    assert "hsts-not-preloaded" not in preload_codes(PRELOAD_CLAIM, "example.com", None)


def test_a_domain_claiming_preload_but_absent_from_the_list_is_reported():
    codes = preload_codes(PRELOAD_CLAIM, "example.com", FakePreloadList("elsewhere.test"))
    assert "hsts-not-preloaded" in codes


def test_a_genuinely_preloaded_domain_is_not_reported():
    codes = preload_codes(PRELOAD_CLAIM, "example.com", FakePreloadList("example.com"))
    assert "hsts-not-preloaded" not in codes


def test_a_domain_that_never_claimed_preload_is_not_reported():
    present = {"strict-transport-security": "max-age=63072000; includeSubDomains"}
    assert "hsts-not-preloaded" not in preload_codes(present, "example.com", FakePreloadList())


def test_membership_is_unchecked_when_the_caller_gives_no_host():
    # analyze() stays usable without one; it just cannot answer this
    codes = preload_codes(PRELOAD_CLAIM, None, FakePreloadList())
    assert "hsts-not-preloaded" not in codes


# ---------------------------------------------------------------------------
# Severity policy
# ---------------------------------------------------------------------------
# Every code the module can emit needs a rating, or findings quietly fall back
# to the default. The corpus above is what makes that checkable.


def _every_finding_headers_can_emit():
    """Every finding the corpus can produce, not just its code.

    The severity tests only need the codes, but the catalog tests need the
    findings themselves: a template that names a field the data does not carry
    is only discoverable by rendering one.
    """
    return [f for f in _emitted()]


def _emitted():
    for name, value, _ in ANALYZER_CASES:
        yield from response._analyze_header(name, value)
    for present in (
        {},
        BOTH,
        WILDCARD_WITH_CREDENTIALS,
        CREDENTIALED_WILDCARDS,
        REPORT_ONLY_ONLY,
        REPORTS_NOWHERE,
        CSP_REPORTS_NOWHERE,
        COOP_REPORTS_NOWHERE,
        COEP_REPORTS_NOWHERE,
        UNDELIVERABLE_ENDPOINT,
        PARTIAL_ENDPOINT,
        INVALID_ENDPOINTS,
        LEGACY_UNDELIVERABLE,
        LEGACY_MIXED,
        LEGACY_INVALID,
        {"x-frame-options": ["DENY", "SAMEORIGIN"]},
    ):
        yield from headers.analyze(_ex(present))
    # the -ineffective pair needs the response to have arrived over plaintext,
    # which no other case in this corpus does
    for present in (DEFINED_ENDPOINT, LEGACY_DEFINED):
        yield from headers.analyze(_ex(present, url="http://example.test/"))
    for present, _ in ISOLATION_CASES:
        yield from headers.analyze(_ex(present))
    with mock.patch.object(hsts, "hstspreload", FakePreloadList()):
        yield from headers.analyze(_ex(PRELOAD_CLAIM, url="https://example.com/"))
    for present, url in COOKIE_CASES:
        yield from headers.analyze(_ex(present, url=url))


# Cookie findings cannot go in ANALYZER_CASES: _analyze_header takes a value,
# and cookie rules need the request scheme and host as well.
COOKIE_CASES = [
    # covered by this response's HSTS: cookie-no-secure drops to a note and says why
    ({"Set-Cookie": ["sid=x"], "Strict-Transport-Security": "max-age=31536000"}, "https://example.com/"),
    ({"Set-Cookie": ["a=b; SameSite=None"]}, "https://example.com/"),
    ({"Set-Cookie": ["a=b; Secure"]}, "http://example.com/"),
    ({"Set-Cookie": ["__Secure-sid=x"]}, "https://example.com/"),
    ({"Set-Cookie": ["=__Host-sid=x"]}, "https://example.com/"),
    # a nameless cookie the browser keeps: the hidden-prefix one above is
    # refused and earns no tier-2 sentence, so this pins "a nameless cookie"
    # as the subject of one
    ({"Set-Cookie": ["=plain"]}, "https://example.com/"),
    ({"Set-Cookie": ["a=b\x00c"]}, "https://example.com/"),
    ({"Set-Cookie": ["a=" + "x" * 4096]}, "https://example.com/"),
    ({"Set-Cookie": ["a=b; SameSite=Strictt; Secure"]}, "https://example.com/"),
    # the bare-flag spelling of the same code: one sentence, no `value` key,
    # so the snapshot pins both wordings rather than only the `=`-bearing one
    ({"Set-Cookie": ["a=b; SameSite; Secure"]}, "https://example.com/"),
    ({"Set-Cookie": ["a=b; Partitioned"]}, "https://example.com/"),
    ({"Set-Cookie": ["a=b; Domain=evil.example"]}, "https://www.example.com/"),
    ({"Set-Cookie": ["lang=en"]}, "https://example.com/"),
    ({"Set-Cookie": ["x=y; SameSite=None; Secure"]}, "https://example.com/"),
    ({"Set-Cookie": ["x=y; Max-Age=60; Secure"]}, "https://example.com/"),
    ({"Set-Cookie": ["x=y; Domain=example.com; Secure"]}, "https://www.example.com/"),
    ({"Set-Cookie": ["a=b; Secure; HttpOnly; SameSite=Lax; Version=1"]}, "https://example.com/"),
    ({"Set-Cookie": ["a=b; HttpOnly; SameSite=Lax; Secrue"]}, "https://example.com/"),
    # A textbook-correct cookie on the IPv6 loopback: silent, because a
    # loopback origin is potentially trustworthy however it is spelled.
    ({"Set-Cookie": ["__Secure-sid=abc; Secure; HttpOnly; SameSite=Lax"]},
     "http://[::1]:8000/"),
    # The flag form of SameSite, so its own sentence reaches the snapshot --
    # it is worded differently from the SameSite=<value> form and was
    # previously rendered by no corpus case.
    ({"Set-Cookie": ["a=b; SameSite; Secure"]}, "https://example.com/"),
]


def _every_code_headers_can_emit():
    codes = {f.code for name, value, _ in ANALYZER_CASES for f in response._analyze_header(name, value)}
    codes |= {f.code for f in headers.analyze(_ex({}))}
    # Some codes exist only in combinations -- coep-no-isolation is about the
    # COOP/COEP pair and no single header can produce it.
    codes |= {
        f.code
        for present, _ in ISOLATION_CASES
        for f in headers.analyze(_ex(present))
    }
    # ...and fp-conflicts and acao-credentials-wildcard each need a pair
    codes |= {f.code for f in headers.analyze(_ex(BOTH))}
    codes |= {f.code for f in headers.analyze(_ex(WILDCARD_WITH_CREDENTIALS))}
    # ...as do the three wildcards that a credentialed response makes literal
    codes |= {f.code for f in headers.analyze(_ex(CREDENTIALED_WILDCARDS))}
    codes |= {f.code for f in headers.analyze(_ex(REPORT_ONLY_ONLY))}
    # ...and ip-endpoints-undefined needs a policy naming a group beside a
    # Reporting-Endpoints header that does not define it
    codes |= {f.code for f in headers.analyze(_ex(REPORTS_NOWHERE))}
    # ...and the three other headers that name a reporting group the same way
    for present in (CSP_REPORTS_NOWHERE, COOP_REPORTS_NOWHERE, COEP_REPORTS_NOWHERE,
                    UNDELIVERABLE_ENDPOINT, INVALID_ENDPOINTS, LEGACY_UNDELIVERABLE,
                    LEGACY_INVALID):
        codes |= {f.code for f in headers.analyze(_ex(present))}
    # ...and the -ineffective pair, which only exists on a plaintext response
    for present in (DEFINED_ENDPOINT, LEGACY_DEFINED):
        codes |= {
            f.code for f in headers.analyze(_ex(present, url="http://example.test/"))
        }
    codes |= {f.code for f in headers.analyze(_ex({"x-frame-options": ["DENY", "SAMEORIGIN"]}))}
    # hsts-not-preloaded needs the optional preload list to be emittable at all
    with mock.patch.object(hsts, "hstspreload", FakePreloadList()):
        codes |= {
            f.code for f in headers.analyze(_ex(PRELOAD_CLAIM, url="https://example.com/"))
        }
    for present, url in COOKIE_CASES:
        codes |= {f.code for f in headers.analyze(_ex(present, url=url))}
    return codes


def test_every_finding_code_has_a_severity():
    assert _every_code_headers_can_emit() <= set(headers.FINDING_SEVERITY)


def test_no_severity_is_mapped_for_a_code_that_cannot_be_emitted():
    assert set(headers.FINDING_SEVERITY) <= _every_code_headers_can_emit()


# ---------------------------------------------------------------------------
# The report schema
# ---------------------------------------------------------------------------
# report() is the whole analysis as plain data: a list of findings and the
# inventories. Findings are a list rather than codes grouped under a severity,
# because a code is no longer unique within a response -- duplicate-headers
# names several headers today, and per-cookie findings repeat within one.


def test_report_is_json_serialisable_with_no_encoder():
    import json

    encoded = json.dumps(headers.report(_ex(RESPONSE)))
    assert json.loads(encoded) == headers.report(_ex(RESPONSE))


def test_the_two_sides_are_nested_so_a_header_name_is_never_ambiguous():
    # Cache-Control is both a request and a response header, so once requests
    # are analysed a bare "header" field could not say which one it meant.
    out = headers.report(_ex(RESPONSE))
    assert set(out) == {"response"}
    assert set(out["response"]) == {"findings", "inventory", "references"}


def test_a_finding_row_carries_its_level_and_data():
    row, = [
        r
        for r in headers.report(_ex({"x-frame-options": "ALLOWALL"}))["response"]["findings"]
        if r["code"] == "xfo-invalid"
    ]
    assert row == {
        "header": "X-Frame-Options",
        "code": "xfo-invalid",
        "level": "error",
        "data": {"value": "ALLOWALL"},
        "consequences": ["clickjacking"],
        "message": headers.describe(headers.Finding(
            "X-Frame-Options", "xfo-invalid", {"value": "ALLOWALL"}
        )),
    }


def test_data_is_always_present_even_when_empty():
    # so a consumer never has to test for the key
    rows = headers.report(_ex({}))["response"]["findings"]
    assert all("data" in row for row in rows)
    assert all(row["data"] == {} for row in rows if row["code"].endswith("-missing"))


def test_the_message_can_be_left_out_entirely():
    rows = headers.report(_ex(RESPONSE), message=False)["response"]["findings"]
    assert rows
    assert all("message" not in row for row in rows)
    assert all(row["data"] is not None for row in rows)


def test_findings_come_out_worst_first():
    levels = [
        r["level"]
        for r in headers.report(_ex({"x-frame-options": "ALLOWALL"}))["response"]["findings"]
    ]
    assert levels == sorted(levels, key=headers.SEVERITIES.index)


def test_one_code_may_appear_twice_in_a_report():
    # the shape the old severity-keyed schema could not express
    rows = headers.report(_ex({"x-frame-options": ["ALLOWALL", "NONSENSE"]}))["response"]["findings"]
    invalid = [r for r in rows if r["code"] == "xfo-invalid"]
    assert [r["data"]["value"] for r in invalid] == ["ALLOWALL", "NONSENSE"]


def test_the_report_carries_every_inventory():
    assert set(headers.report(_ex(RESPONSE))["response"]["inventory"]) == {
        "security",
        "missing",
        "deprecated",
        "information",
        "caching",
        "cookies",
    }


def test_a_finding_carries_its_consequences():
    present = headers.parse_headers([("Content-Security-Policy", "script-src 'unsafe-inline'")])
    doc = headers.report(_ex(present))
    row = next(f for f in doc["response"]["findings"] if f["code"] == "csp-unsafe-inline")
    assert row["consequences"] == ["xss"]


def test_consequences_are_always_present_even_when_empty():
    # The `data` rule: content this package derived is always there, so a
    # consumer never has to test for the key.
    present = headers.parse_headers([("Report-To", "not json")])
    doc = headers.report(_ex(present))
    row = next(f for f in doc["response"]["findings"] if f["code"] == "rt-invalid")
    assert row["consequences"] == []


def test_the_references_block_collects_headers_and_taxonomy():
    present = headers.parse_headers([("X-Frame-Options", "ALLOWALL")])
    block = headers.report(_ex(present))["response"]["references"]
    assert "X-Frame-Options" in block["headers"]
    assert "CWE-1021" in block["taxonomy"]
    assert "CAPEC-222" in block["taxonomy"]


def test_the_references_block_is_deduped_and_sorted_numerically():
    present = headers.parse_headers([("X-Frame-Options", "ALLOWALL")])
    block = headers.report(_ex(present))["response"]["references"]
    assert block["headers"] == sorted(set(block["headers"]))
    # CWE-1021 after CWE-79: by scheme then numeric id, not lexically.
    cwes = [i for i in block["taxonomy"] if i.startswith("CWE-")]
    assert cwes == sorted(cwes, key=lambda i: int(i.split("-")[1]))


def test_the_references_headers_are_canonical_not_lowercased():
    """The block must read the name from CODE_HEADER, never off the finding.

    duplicate-headers is the one finding that carries a lowercased header
    name -- read straight out of the header mapping -- while every other
    finding carries canonical casing. An implementation that sources names
    from `finding.header` instead of `CODE_HEADER` gets every ordinary case
    right and only breaks on duplicate-headers, where it emits a lowercased
    name that `header_url()` cannot resolve. A prior version of this test used
    a two-value X-Frame-Options case (one invalid value alongside a valid one)
    to force a duplicate-headers finding to appear beside an xfo-invalid one,
    but its assertion checked the block for the *xfo-invalid* finding's name
    -- which is canonical under both implementations -- so it could not tell
    the two apart. This constructs the discriminating case directly: a single
    finding whose header is already lowercased, exactly as duplicate-headers
    findings are built.
    """
    from http_security_test.reporting import _references

    block = _references([headers.Finding("x-frame-options", "xfo-missing", {})])
    assert block["headers"] == ["X-Frame-Options"]


def test_references_is_fed_by_findings_only():
    """The block follows the findings, not the inventory, and they differ.

    Cross-Origin-Embedder-Policy is missing from this response and the
    inventory says so -- but coep-missing is suppressed unless COOP asks for
    isolation, so no finding names it and it must not reach the reading list.
    An implementation sourcing names from inventory()["missing"] passes every
    other test in this file and fails this one.
    """
    present = headers.parse_headers([("X-Frame-Options", "ALLOWALL")])
    document = headers.report(_ex(present))
    block = document["response"]["references"]
    inventory_missing = document["response"]["inventory"]["missing"]
    assert "Cross-Origin-Embedder-Policy" in inventory_missing
    assert "Cross-Origin-Embedder-Policy" not in block["headers"]
    # ...and every name that IS there was named by a finding
    named = {headers.CODE_HEADER[f["code"]] for f in document["response"]["findings"]}
    assert set(block["headers"]) == named - {None}


# ---------------------------------------------------------------------------
# The raw blobs
# ---------------------------------------------------------------------------
# Optional passthrough: this package never fetches anything. They are here so a
# report is reproducible -- the bytes that produced the findings travel with
# them and a later version can be run over the same input.

RAW_RESPONSE = b"HTTP/1.1 200 OK\r\nServer: caf\xe9-server/1.0\r\nX-Frame-Options: ALLOWALL\r\n\r\nbody \xff"
RAW_REQUEST = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"


def test_a_report_without_blobs_has_neither_key():
    out = headers.report(_ex(RESPONSE))
    assert "raw" not in out["response"]
    assert "request" not in out


def test_the_response_blob_round_trips_to_the_same_bytes():
    import base64

    out = headers.report(_ex(headers.parse_raw_headers(RAW_RESPONSE), raw=RAW_RESPONSE))
    assert base64.b64decode(out["response"]["raw"]) == RAW_RESPONSE


def test_the_blob_stays_analysable_so_a_report_is_reproducible():
    import base64

    out = headers.report(_ex(headers.parse_raw_headers(RAW_RESPONSE), raw=RAW_RESPONSE))
    again = headers.parse_raw_headers(base64.b64decode(out["response"]["raw"]))
    assert [r["code"] for r in out["response"]["findings"]] == [
        f.code for f in headers.order_findings(headers.analyze(_ex(again)))
    ]


def test_text_is_encoded_the_way_parse_raw_headers_decodes_it():
    # latin-1 both ways, so a value that came out of parse_raw_headers goes
    # back in unchanged -- utf-8 here would corrupt the caf\xe9 banner
    import base64

    as_text = RAW_RESPONSE.decode("latin-1")
    out = headers.report(_ex({}, raw=as_text))
    assert base64.b64decode(out["response"]["raw"]) == RAW_RESPONSE


def test_a_request_blob_gets_its_own_key():
    out = headers.report(_ex(RESPONSE, request_raw=RAW_REQUEST))
    assert set(out) == {"response", "request"}
    assert set(out["request"]) == {"raw"}
    assert "findings" not in out["request"]


def test_a_report_with_blobs_is_still_json_serialisable():
    import json

    out = headers.report(_ex(RESPONSE, raw=RAW_RESPONSE, request_raw=RAW_REQUEST))
    assert json.loads(json.dumps(out)) == out


# ---------------------------------------------------------------------------
# The message catalog
# ---------------------------------------------------------------------------
# The analysers hold no prose: they emit (header, code, data, level) and
# catalog.py turns that into a sentence. Three things can go wrong, and each is pinned
# here, because none of them shows up as a failing analysis -- they show up as
# a crash or a blank in whatever renders the findings.


SNAPSHOT = pathlib.Path(__file__).parent / "rendered_messages.txt"


def _rendered():
    """Every distinct sentence the package can produce, sorted.

    A set, not a list: the corpus renders some codes from several cases and
    the duplicates say nothing. Sorted so the file is a readable diff rather
    than a churn of reordered lines.
    """
    rows = {
        "%s\t%s\t%s" % (f.code, f.header, headers.describe(f))
        for f in _every_finding_headers_can_emit()
    }
    return "".join(line + "\n" for line in sorted(rows))


def test_rendered_messages_match_the_snapshot():
    """The wording of every finding, pinned.

    The catalog is one file of prose that nothing else reads, which makes an
    accidental edit to it invisible: no analysis changes, no test about codes
    fails, and the sentence a consumer sees is quietly different. This is the
    check that noticed nothing when the messages moved out of the analysers --
    275 renderings, zero drift -- and it is here so the next edit gets the same
    treatment for free.

    Regenerate deliberately, never to make a red test green:

        UPDATE_MESSAGE_SNAPSHOT=1 python -m pytest tests/ -k snapshot

    then read the diff before keeping it.
    """
    current = _rendered()
    if os.environ.get("UPDATE_MESSAGE_SNAPSHOT"):
        SNAPSHOT.write_text(current)
    assert current == SNAPSHOT.read_text()


def test_the_snapshot_covers_every_code():
    # Without this the snapshot could pin three messages and pass forever.
    pinned = {line.split("\t")[0] for line in SNAPSHOT.read_text().splitlines()}
    assert pinned == set(headers.FINDING_SEVERITY)


def test_every_emittable_code_has_a_message():
    assert _every_code_headers_can_emit() <= set(headers.MESSAGES)


def test_no_message_is_written_for_a_code_that_cannot_be_emitted():
    assert set(headers.MESSAGES) <= _every_code_headers_can_emit()


def test_every_finding_renders_without_a_missing_field():
    # The failure this catches: a template naming {sources} beside data that
    # carries "directives". Nothing else notices until a consumer asks for the
    # sentence, which may be long after the analysis was trusted.
    for finding in _every_finding_headers_can_emit():
        rendered = headers.describe(finding)
        assert rendered
        assert "{" not in rendered


def test_no_analyser_builds_a_sentence():
    """The point of the split, stated as the thing that would undo it.

    Prose in a comment or a docstring is ordinary English and welcome; what
    must not come back is a sentence passed to Finding(), because that is the
    coupling the catalog exists to remove. So this reads the syntax rather than
    the text: the third argument to Finding() is data, and data is never a
    string and never a string being formatted.
    """
    import ast
    import pathlib

    import http_security_test

    root = pathlib.Path(http_security_test.__file__).parent
    offenders = []
    for module in sorted(root.glob("*.py")):
        for node in ast.walk(ast.parse(module.read_text())):
            if not (isinstance(node, ast.Call) and getattr(node.func, "id", None) == "Finding"):
                continue
            if len(node.args) < 3:
                continue
            if isinstance(node.args[2], (ast.Constant, ast.BinOp, ast.JoinedStr)):
                offenders.append("%s:%d" % (module.name, node.lineno))
    assert offenders == []


def test_data_is_the_machine_readable_half():
    finding, = response._analyze_header("X-Frame-Options", "ALLOWALL")
    assert finding.data == {"value": "ALLOWALL"}
    # ...and the sentence is built from exactly that, not from a second copy
    assert headers.describe(finding) == headers.MESSAGES["xfo-invalid"].format(
        value="ALLOWALL"
    )


def test_unknown_codes_fall_back_to_warning():
    # a new check upstream must not crash a scan
    assert headers.severity("some-future-code") == "warning"


def test_severity_values_match_the_documented_policy():
    # The completeness tests above check only which codes are rated. These
    # anchor what they are rated, so a flipped value cannot land silently.
    counts = collections.Counter(headers.FINDING_SEVERITY.values())
    assert counts == {"error": 48, "warning": 27, "note": 47}
    # An explicitly-defaulted header is rated exactly as its absence is, so
    # neither spelling of the same posture reads better than the other
    assert (
        headers.FINDING_SEVERITY["coep-unsafe-none"]
        == headers.FINDING_SEVERITY["coep-missing"]
    )
    assert (
        headers.FINDING_SEVERITY["corp-cross-origin"]
        == headers.FINDING_SEVERITY["corp-missing"]
    )
    # Hardening COOP to same-origin surfaces coep-missing. That must never cost
    # the site a warning, or the tool would penalise the stronger configuration.
    assert headers.FINDING_SEVERITY["coep-missing"] == "note"
    # One anchor per severity, each a policy decision the design calls out
    assert headers.FINDING_SEVERITY["hsts-missing"] == "error"
    assert headers.FINDING_SEVERITY["csp-no-base-uri"] == "warning"
    assert headers.FINDING_SEVERITY["pp-missing"] == "note"
    # The code names the value, not its age: ALLOW-FROM is an error because no
    # browser honours it, which a -deprecated suffix would have understated.
    assert headers.FINDING_SEVERITY["xfo-allow-from"] == "error"


def test_a_finding_without_a_level_uses_its_code_default():
    finding = headers.Finding("Strict-Transport-Security", "hsts-missing")
    assert headers.level_of(finding) == "error"


def test_a_finding_can_carry_its_own_level():
    finding = headers.Finding("Set-Cookie", "hsts-missing", {}, "note")
    assert headers.level_of(finding) == "note"
    # The table is untouched: the override is per finding, not per code.
    assert headers.severity("hsts-missing") == "error"


def test_identity_ignores_the_level():
    # Two findings that differ only in level are the same finding. The level is
    # always derived from `data`, so this can only happen by mistake.
    a = headers.Finding("Set-Cookie", "hsts-missing", {"cookie": "sid"}, "note")
    b = headers.Finding("Set-Cookie", "hsts-missing", {"cookie": "sid"}, "error")
    assert headers.identity(a) == headers.identity(b)


def test_every_escalatable_code_is_a_real_code():
    assert headers.ESCALATABLE <= set(headers.FINDING_SEVERITY)


def test_only_escalatable_codes_ever_carry_an_explicit_level():
    # The converse of the check above, and the one that makes `hst explain`
    # honest when it calls a code's FINDING_SEVERITY entry a floor: a finding
    # with an explicit level is claiming its code can be escalated, so a code
    # outside ESCALATABLE had better never carry one. Walks the raw Finding
    # (not level_of()'s resolved value), because a code that always defaults
    # to None would pass this vacuously if it were checked after resolution.
    for present, url in COOKIE_CASES:
        for finding in headers.analyze(_ex(present, url=url)):
            assert finding.level is None or finding.code in headers.ESCALATABLE


def test_a_nameless_cookie_gets_a_readable_subject_not_a_leading_space():
    # rfc6265bis 5.2 step 3 makes an empty name a legal cookie -- see
    # cookies.parse_set_cookie -- and every cookie template opens with
    # "{cookie} ...". Left unhandled, `data["cookie"] == ""` renders a
    # leading space where a subject belongs (Task 6 review, IMPORTANT 5).
    finding = headers.Finding("Set-Cookie", "cookie-no-httponly",
                              {"cookie": "", "evidence": []})
    rendered = headers.describe(finding)
    assert not rendered.startswith(" ")
    assert rendered.startswith("a nameless cookie")


def test_a_nameless_cookies_unknown_attribute_still_composes_a_subject():
    # cookie-unknown-attribute's template also opens with {cookie}, and its
    # display function composes with _cookie_subject rather than reading
    # data["cookie"] directly -- this pins that composition rather than
    # leaving it incidental (Task 7).
    finding = headers.Finding("Set-Cookie", "cookie-unknown-attribute",
                              {"cookie": "", "attribute": "version"})
    rendered = headers.describe(finding)
    assert not rendered.startswith(" ")
    assert rendered.startswith("a nameless cookie sets the attribute version")


def test_every_level_a_finding_carries_is_a_real_severity():
    # A typo'd level would sort wrong and render wrong, and nothing else would
    # notice: order_findings does SEVERITIES.index(...), which raises, and
    # --min-level compares an index. This is the guard for the whole corpus.
    for present, url in COOKIE_CASES:
        for finding in headers.analyze(_ex(present, url=url)):
            assert headers.level_of(finding) in headers.SEVERITIES


def test_order_findings_puts_the_worst_first():
    findings = [
        headers.Finding("H", "csp-no-base-uri", "warning-level"),
        headers.Finding("H", "xxp-deprecated", "info-level"),
        headers.Finding("H", "csp-unsafe-inline", "error-level"),
    ]
    ordered = headers.order_findings(findings)
    assert [f.code for f in ordered] == [
        "csp-unsafe-inline",
        "csp-no-base-uri",
        "xxp-deprecated",
    ]


def test_order_findings_keeps_equal_severities_in_emission_order():
    findings = [
        headers.Finding("H", "csp-no-base-uri", "first"),
        headers.Finding("H", "csp-no-object-src", "second"),
    ]
    ordered = headers.order_findings(findings)
    assert [f.code for f in ordered] == ["csp-no-base-uri", "csp-no-object-src"]


# ---------------------------------------------------------------------------
# Consequences
# ---------------------------------------------------------------------------
# Two tables and three invariants. The severities and the message templates are
# both bijections with the emittable codes; these are held to the same standard,
# because a code with no entry would silently report no risk at all.


def test_every_emittable_code_declares_consequences():
    assert _every_code_headers_can_emit() <= set(headers.CODE_CONSEQUENCES)


def test_no_consequences_are_declared_for_a_code_that_cannot_be_emitted():
    assert set(headers.CODE_CONSEQUENCES) <= _every_code_headers_can_emit()


def test_every_slug_a_code_names_is_defined():
    named = {s for slugs in headers.CODE_CONSEQUENCES.values() for s in slugs}
    assert named <= set(headers.CONSEQUENCES)


def test_every_defined_slug_is_named_by_some_code():
    # Without this the vocabulary could grow entries nothing ever emits, which
    # is how a catalogue rots: the table looks maintained and half of it is dead.
    named = {s for slugs in headers.CODE_CONSEQUENCES.values() for s in slugs}
    assert set(headers.CONSEQUENCES) <= named


def test_consequences_are_tuples_not_sets():
    # A set literal reorders per process and makes output nondeterministic.
    for code, slugs in headers.CODE_CONSEQUENCES.items():
        assert isinstance(slugs, tuple), code
    for slug, entry in headers.CONSEQUENCES.items():
        assert isinstance(entry.taxonomy, tuple), slug


def test_every_taxonomy_identifier_resolves():
    for slug, entry in headers.CONSEQUENCES.items():
        for identifier in entry.taxonomy:
            assert references.taxonomy_url(identifier) is not None, (slug, identifier)


CONSEQUENCES_SNAPSHOT = pathlib.Path(__file__).parent / "rendered_consequences.txt"


def _rendered_consequences():
    """Every consequence entry's slug, name and text, sorted by slug.

    Unlike the message snapshot this needs no corpus to drive it: CONSEQUENCES
    is a fixed table and every entry renders unconditionally, so it is one row
    per slug rather than one row per distinct rendering.
    """
    rows = {
        "%s\t%s\t%s" % (slug, entry.name, entry.text)
        for slug, entry in headers.CONSEQUENCES.items()
    }
    return "".join(line + "\n" for line in sorted(rows))


def test_rendered_consequences_match_the_snapshot():
    """The wording of every consequence entry, pinned.

    catalog.CONSEQUENCES is prose that nothing else reads: no analysis
    changes and no test about codes or slugs fails if a `.text` or `.name` is
    edited by accident, so the sentence `hst explain` prints is quietly
    different and nothing on this side notices. This is the same guard
    `test_rendered_messages_match_the_snapshot` is, aimed at the other prose
    table -- CONSEQUENCES grew eight entries in this branch with no snapshot
    of its own until now.

    Regenerate deliberately, never to make a red test green:

        UPDATE_CONSEQUENCES_SNAPSHOT=1 python -m pytest tests/ -k rendered_consequences

    then read the diff before keeping it.
    """
    current = _rendered_consequences()
    if os.environ.get("UPDATE_CONSEQUENCES_SNAPSHOT"):
        CONSEQUENCES_SNAPSHOT.write_text(current)
    assert current == CONSEQUENCES_SNAPSHOT.read_text()


def test_the_consequences_snapshot_covers_every_slug():
    # Without this the snapshot could pin three entries and pass forever.
    pinned = {
        line.split("\t")[0] for line in CONSEQUENCES_SNAPSHOT.read_text().splitlines()
    }
    assert pinned == set(headers.CONSEQUENCES)


# ---------------------------------------------------------------------------
# The CODE_TAXONOMY overlay
# ---------------------------------------------------------------------------
# A sparse table on top of the consequence slugs' own taxonomy: a specific
# published identifier, where one describes a code better than its slug's
# general classification does. taxonomy() unions the two, and the overlay is
# deliberately not a bijection with the emittable codes.


def test_the_overlay_adds_to_a_slug_rather_than_replacing_it():
    # Union, never replace. Adding precision must not delete the general
    # classification: CAPEC-209 is a Detailed pattern beneath CAPEC-63.
    ids = headers.taxonomy("xcto-missing")
    assert "CAPEC-209" in ids
    assert "CWE-79" in ids and "CAPEC-63" in ids


def test_a_code_with_no_overlay_entry_inherits_its_slugs():
    assert headers.taxonomy("csp-unsafe-inline") == ("CAPEC-63", "CWE-79")


def test_a_code_with_no_consequence_has_no_taxonomy():
    assert headers.taxonomy("rt-invalid") == ()


def test_taxonomy_is_sorted_by_scheme_then_numeric_id():
    # Not lexically, or CWE-1021 sorts before CWE-79.
    assert headers.taxonomy("xfo-missing") == ("CAPEC-103", "CAPEC-222", "CWE-1021")


def test_the_overlay_is_partial_and_only_checked_one_way():
    """The one deliberately non-bijective table in the package.

    An absent entry means "no better id was found", not "none exists", so
    completeness is not a property it claims. Do not make this symmetrical by
    minting 102 curated entries to satisfy a test.
    """
    assert set(headers.CODE_TAXONOMY) <= _every_code_headers_can_emit()
    for code, ids in headers.CODE_TAXONOMY.items():
        assert isinstance(ids, tuple), code
        for identifier in ids:
            assert references.taxonomy_url(identifier) is not None, (code, identifier)


# ---------------------------------------------------------------------------
# Feature-Policy alongside its successor
# ---------------------------------------------------------------------------
# Only Chromium reads either header, and it reads both, so the superseded
# spelling decides something only when it stands alone.

STANDALONE = {"feature-policy": "geolocation *"}
BOTH = dict(STANDALONE, **{"permissions-policy": "geolocation=()"})


def fp_codes(present):
    return sorted(f.code for f in headers.analyze(_ex(present)) if f.code.startswith("fp-"))


def test_a_standalone_feature_policy_is_judged_on_its_contents():
    assert fp_codes(STANDALONE) == ["fp-deprecated", "fp-wildcard"]


def test_a_feature_the_successor_also_sets_is_not_judged_on_the_old_header():
    # Chromium's PermissionsPolicyParser::ParseHeader keeps the Permissions-
    # Policy declaration for a feature both headers set, so the old one's
    # wildcard decides nothing for it
    assert "fp-wildcard" not in fp_codes(BOTH)


def test_a_feature_only_the_old_header_sets_is_still_live_in_the_merge():
    # ...but it appends every Feature-Policy declaration the new header does
    # not name, so a wildcard there is the policy that applies
    present = dict(STANDALONE, **{"permissions-policy": "camera=()"})
    assert "fp-wildcard" in fp_codes(present)


def test_a_feature_policy_wildcard_is_narrowed_to_the_features_the_merge_keeps():
    present = {"feature-policy": "geolocation *; camera *", "permissions-policy": "geolocation=()"}
    (finding,) = [f for f in headers.analyze(_ex(present)) if f.code == "fp-wildcard"]
    assert finding.data == {"features": ["camera"]}


def test_two_policies_that_disagree_are_reported():
    assert "fp-conflicts" in fp_codes(BOTH)


def test_two_policies_that_agree_are_not_reported():
    agreeing = {"feature-policy": "geolocation 'none'", "permissions-policy": "geolocation=()"}
    assert "fp-conflicts" not in fp_codes(agreeing)


def test_the_two_spellings_of_no_origins_compare_equal():
    # Feature-Policy writes it 'none'; Permissions-Policy writes it ()
    assert policies._allowlist(["'none'".strip("'")]) == policies._allowlist([])


def test_features_only_one_header_names_are_not_a_disagreement():
    partial = {"feature-policy": "camera 'none'", "permissions-policy": "geolocation=()"}
    assert "fp-conflicts" not in fp_codes(partial)


# ---------------------------------------------------------------------------
# CORS across the pair
# ---------------------------------------------------------------------------

WILDCARD_WITH_CREDENTIALS = {
    "access-control-allow-origin": "*",
    "access-control-allow-credentials": "true",
}


def acao_codes(present):
    return sorted(f.code for f in headers.analyze(_ex(present)) if f.code.startswith("acao-"))


def test_a_wildcard_with_credentials_is_the_pairing_browsers_refuse():
    assert acao_codes(WILDCARD_WITH_CREDENTIALS) == ["acao-credentials-wildcard"]


def test_the_refused_pairing_subsumes_the_plain_wildcard_note():
    # the wildcard never takes effect at all, so saying it is permissive misleads
    assert "acao-wildcard" not in acao_codes(WILDCARD_WITH_CREDENTIALS)


def test_the_refused_pairing_needs_credentials_that_browsers_read_as_yes():
    # `True` is not the byte string Fetch compares against, so no credentialed
    # request ever reaches the wildcard: the response shares itself with every
    # origin exactly as an ordinary `*` does, and that is what to report.
    present = {
        "access-control-allow-origin": "*",
        "access-control-allow-credentials": "True",
    }
    assert cors_codes(present) == ["acac-ineffective", "acao-wildcard"]


def test_credentials_without_a_wildcard_is_an_ordinary_configuration():
    present = {
        "access-control-allow-origin": "https://a.test",
        "access-control-allow-credentials": "true",
    }
    assert acao_codes(present) == []


def test_a_repeated_allow_origin_is_the_list_browsers_reject():
    # Fetch's CORS check *gets* the header, and getting a repeated header joins
    # its values with `, `. So two individually valid origins arrive at the
    # byte-comparison as one string that is not any origin, and no cross-origin
    # read succeeds -- the same defect as a comma written by hand.
    present = headers.parse_headers(
        [
            ("Access-Control-Allow-Origin", "https://a.test"),
            ("Access-Control-Allow-Origin", "https://b.test"),
        ]
    )
    assert acao_codes(present) == ["acao-multiple-origins"]


def test_a_header_repeated_with_one_value_is_still_that_one_value():
    # ...and the joined string is `https://a.test, https://a.test`, which is not
    # a serialized origin either. Both engines would reject it, so this is the
    # same finding and not a false positive on a benignly duplicated header.
    present = headers.parse_headers(
        [
            ("Access-Control-Allow-Origin", "https://a.test"),
            ("Access-Control-Allow-Origin", "https://a.test"),
        ]
    )
    assert acao_codes(present) == ["acao-multiple-origins"]


# The wildcard is a literal token whenever the request's credentials mode is
# `include`: Fetch's CORS-preflight fetch tests `methods does not contain *`
# only after `request's credentials mode is include` has already failed, and
# does the same for header names. So each of these three grants exactly nothing
# on the credentialed requests the response has asked browsers to permit.

CREDENTIALED = {
    "access-control-allow-origin": "https://a.test",
    "access-control-allow-credentials": "true",
}


# all three at once, for the corpus that proves every code is reachable
CREDENTIALED_WILDCARDS = CREDENTIALED | {
    "access-control-allow-methods": "*",
    "access-control-allow-headers": "*",
    "access-control-expose-headers": "*",
}


def cors_codes(present):
    return sorted(
        f.code
        for f in headers.analyze(_ex(present))
        if f.code[:4] in ("acao", "acac", "acam", "acah", "aceh", "acma")
    )


def test_allow_methods_wildcard_with_credentials_grants_no_method():
    present = CREDENTIALED | {"access-control-allow-methods": "*"}
    assert cors_codes(present) == ["acam-credentials-wildcard"]


def test_allow_headers_wildcard_with_credentials_grants_no_header():
    present = CREDENTIALED | {"access-control-allow-headers": "*"}
    assert cors_codes(present) == ["acah-credentials-wildcard"]


def test_expose_headers_wildcard_with_credentials_exposes_nothing():
    present = CREDENTIALED | {"access-control-expose-headers": "*"}
    assert cors_codes(present) == ["aceh-credentials-wildcard"]


def test_a_fully_specified_credentialed_response_raises_nothing():
    # The ordinary shape of a working credentialed endpoint: one origin, and
    # every method and header named rather than wildcarded -- Authorization
    # included, which is the one name a * could never have covered anyway.
    # This is the configuration the whole family exists to let someone write,
    # and a tool that finds fault with it is worse than no tool.
    present = CREDENTIALED | {
        "access-control-allow-methods": "GET, POST, OPTIONS",
        "access-control-allow-headers": "Content-Type, Authorization",
        "access-control-expose-headers": "X-Total-Count",
        "access-control-max-age": "600",
    }
    assert cors_codes(present) == []


def test_the_same_wildcards_are_an_ordinary_configuration_without_credentials():
    present = {
        "access-control-allow-origin": "*",
        "access-control-allow-methods": "*",
        "access-control-allow-headers": "*",
        "access-control-expose-headers": "*",
    }
    # the plain wildcard note stands; nothing here is contradicted
    assert cors_codes(present) == ["acao-wildcard"]


def test_credentials_that_never_take_effect_contradict_no_wildcard():
    # `True` is not `true`, so the credentials never apply and the wildcards
    # mean what they ordinarily mean. Reporting them as refused would be wrong
    # twice over: the pairing browsers refuse is not the one on the wire.
    present = {
        "access-control-allow-origin": "https://a.test",
        "access-control-allow-credentials": "True",
        "access-control-allow-methods": "*",
    }
    assert cors_codes(present) == ["acac-ineffective"]


# ---------------------------------------------------------------------------
# Policies under test
# ---------------------------------------------------------------------------
# Report-only is how a policy is rolled out safely, so it is never a defect --
# but a response carrying only the report-only spelling enforces nothing, which
# is easy to mistake for protection.

REPORT_ONLY_ONLY = {
    "content-security-policy-report-only": "default-src 'none'",
    "cross-origin-embedder-policy-report-only": 'require-corp; report-to="coep"',
    "cross-origin-opener-policy-report-only": "same-origin",
    "integrity-policy-report-only": "blocked-destinations=(script)",
}


def unenforced_codes(present):
    return sorted(f.code for f in headers.analyze(_ex(present)) if f.code.endswith("-ro-unenforced"))


def test_a_policy_only_in_report_only_mode_is_reported():
    assert unenforced_codes(REPORT_ONLY_ONLY) == [
        "coep-ro-unenforced",
        "coop-ro-unenforced",
        "csp-ro-unenforced",
        "ip-ro-unenforced",
    ]


def test_report_only_beside_an_enforcing_policy_is_ordinary_practice():
    # testing the next policy while the current one enforces
    present = dict(REPORT_ONLY_ONLY)
    present.update({
        "content-security-policy": "default-src 'self'",
        "cross-origin-embedder-policy": "require-corp",
        "cross-origin-opener-policy": "same-origin",
        "integrity-policy": "blocked-destinations=(script)",
    })
    assert unenforced_codes(present) == []


# ---------------------------------------------------------------------------
# Integrity-Policy reporting
# ---------------------------------------------------------------------------
# The endpoints directive carries group names; the URLs behind them live in a
# Reporting-Endpoints header. Neither header can answer this alone.

REPORTS_NOWHERE = {"integrity-policy": "blocked-destinations=(script), endpoints=(sri)"}


def ip_codes(present):
    return sorted(f.code for f in headers.analyze(_ex(present)) if f.code.startswith("ip-"))


def test_a_reporting_group_nothing_defines_is_reported():
    assert ip_codes(REPORTS_NOWHERE) == ["ip-endpoints-undefined"]


def test_a_defined_reporting_group_is_ordinary_practice():
    present = dict(REPORTS_NOWHERE, **{"reporting-endpoints": 'sri="https://example.test/r"'})
    assert ip_codes(present) == []


def test_only_the_named_group_counts():
    # a Reporting-Endpoints header that defines some other group leaves this
    # policy reporting into nothing just as surely as no header at all
    present = dict(REPORTS_NOWHERE, **{"reporting-endpoints": 'csp="https://example.test/r"'})
    assert ip_codes(present) == ["ip-endpoints-undefined"]


def test_a_policy_that_names_no_endpoints_is_not_asked_about_reporting():
    assert ip_codes({"integrity-policy": "blocked-destinations=(script)"}) == []


def test_an_unreadable_report_to_earns_integrity_policy_the_doubt_too():
    present = dict(REPORTS_NOWHERE, **{"report-to": "not json at all"})
    assert ip_codes(present) == []


def test_a_policy_that_blocks_nothing_is_not_asked_about_reporting():
    # _analyze_ip already answers "once the policy enforces nothing, what its
    # other directives say decides nothing either" -- the cross-header rule has
    # to agree, or it renders "violations are caught and never delivered" about
    # a policy that can catch none
    assert ip_codes({"integrity-policy": "endpoints=(ep)"}) == ["ip-no-blocked-destinations"]
    assert ip_codes({"integrity-policy": "blocked-destinations=(style), endpoints=(ep)"}) == [
        "ip-no-blocked-destinations"
    ]


def test_an_unparseable_policy_is_not_also_asked_about_reporting():
    # it enforces nothing, so where it would have reported decides nothing
    assert ip_codes({"integrity-policy": "blocked-destinations=script"}) == ["ip-invalid"]


def test_the_report_only_spelling_is_left_alone():
    # principle: report-only content is never analyzed, even where the same
    # defect in it would arguably matter more
    present = {"integrity-policy-report-only": "blocked-destinations=(script), endpoints=(sri)"}
    assert "ip-endpoints-undefined" not in ip_codes(present)


def test_the_content_of_a_report_only_header_is_not_judged():
    # it blocks nothing, so what it permits decides nothing
    assert response._analyze_header("Content-Security-Policy-Report-Only", "script-src 'unsafe-inline'") == []


# ---------------------------------------------------------------------------
# CSP, COOP and COEP reporting groups
# ---------------------------------------------------------------------------
# The same defect Integrity-Policy already reports, for the three other headers
# that name a reporting group. Each still enforces; what it loses is any way of
# finding out that it fired.

CSP_REPORTS_NOWHERE = {
    "content-security-policy": "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; report-to csp-ep"
}
COOP_REPORTS_NOWHERE = {"cross-origin-opener-policy": 'same-origin; report-to="coop-ep"'}
COEP_REPORTS_NOWHERE = {"cross-origin-embedder-policy": 'require-corp; report-to="coep-ep"'}
UNDELIVERABLE_ENDPOINT = {"reporting-endpoints": 'csp-ep="http://example.test/r"'}
# one some browsers deliver to and one none does, in one header: both wordings
PARTIAL_ENDPOINT = {"reporting-endpoints": 'dev="http://localhost:9000/r", rel="reports", off="http://example.test/r"'}
DEFINED_ENDPOINT = {"reporting-endpoints": 'csp-ep="https://example.test/r"'}
INVALID_ENDPOINTS = {"reporting-endpoints": 'CSP-EP="https://example.test/r"'}
LEGACY_UNDELIVERABLE = {"report-to": '{"group":"g","endpoints":[{"url":"http://example.test/r"}]}'}
# a dead endpoint beside a live one: the group is still delivered to
LEGACY_MIXED = {"report-to": '{"group":"g","endpoints":[{"url":"https://example.test/r"},{"url":"http://example.test/r"}]}'}
LEGACY_DEFINED = {"report-to": '{"group":"g","endpoints":[{"url":"https://example.test/r"}]}'}
LEGACY_INVALID = {"report-to": "not json at all"}


def group_codes(present):
    return sorted(
        f.code for f in headers.analyze(_ex(present)) if f.code.endswith("-report-to-undefined")
    )


def test_a_csp_reporting_group_nothing_defines_is_reported():
    assert group_codes(CSP_REPORTS_NOWHERE) == ["csp-report-to-undefined"]


def test_a_coop_reporting_group_nothing_defines_is_reported():
    assert group_codes(COOP_REPORTS_NOWHERE) == ["coop-report-to-undefined"]


def test_a_coep_reporting_group_nothing_defines_is_reported():
    assert group_codes(COEP_REPORTS_NOWHERE) == ["coep-report-to-undefined"]


def test_a_defined_group_is_ordinary_practice():
    present = dict(CSP_REPORTS_NOWHERE, **{"reporting-endpoints": 'csp-ep="https://example.test/r"'})
    assert group_codes(present) == []


def test_only_the_group_the_policy_names_counts():
    present = dict(CSP_REPORTS_NOWHERE, **{"reporting-endpoints": 'other="https://example.test/r"'})
    assert group_codes(present) == ["csp-report-to-undefined"]


def test_a_policy_naming_no_group_is_not_asked_about_reporting():
    assert group_codes({"content-security-policy": "default-src 'none'"}) == []
    assert group_codes({"cross-origin-opener-policy": "same-origin"}) == []


def test_a_policy_that_applies_nothing_is_not_asked_about_reporting():
    # COEP unsafe-none opts into nothing, so it blocks nothing, so it has
    # nothing to report -- and the sentence this code renders ("the policy
    # applies and every report it would have sent is discarded") would be false
    assert group_codes({"cross-origin-embedder-policy": 'unsafe-none; report-to="grp"'}) == []
    assert group_codes({"cross-origin-opener-policy": 'unsafe-none; report-to="grp"'}) == []


def test_a_policy_browsers_will_not_honour_is_not_asked_about_reporting():
    # an unrecognised value falls back to unsafe-none, which is the same case
    assert group_codes({"cross-origin-embedder-policy": 'require-corps; report-to="grp"'}) == []
    assert group_codes({"cross-origin-opener-policy": 'same-origins; report-to="grp"'}) == []


def test_some_other_parameter_is_not_mistaken_for_a_reporting_group():
    # a structured field item may carry any parameter; only report-to names a
    # group, and reading the wrong one invents a finding out of nothing
    assert group_codes({"cross-origin-opener-policy": 'same-origin; anonymous="x"'}) == []
    assert group_codes({"cross-origin-embedder-policy": 'require-corp; foo="bar"'}) == []


def test_the_data_carries_every_undefined_group():
    present = {
        "content-security-policy": "default-src 'none'; report-to a b",
        "reporting-endpoints": 'b="https://example.test/r"',
    }
    finding = next(f for f in headers.analyze(_ex(present)) if f.code == "csp-report-to-undefined")
    assert finding.data == {"groups": ["a"]}


def test_report_only_spellings_are_left_alone():
    # parked deliberately: a report-only policy is a trial the author knows is
    # not enforcing, so its plumbing belongs behind a tool's switch
    present = {
        "content-security-policy-report-only": "default-src 'none'; report-to csp-ep",
        "cross-origin-opener-policy-report-only": 'same-origin; report-to="coop-ep"',
    }
    assert group_codes(present) == []


# -- an endpoint the browser will not deliver to ------------------------------
# A defect in the endpoint's definition belongs to the header that defined it,
# not to every policy that named the group: one bad URL is one fact however
# many policies point at it. So the group counts as defined -- the referencing
# headers stay quiet -- and Reporting-Endpoints answers for the URL.


def endpoint_codes(present, secure=True, host=None):
    # both spellings of the defining header, so a code cannot hide behind the
    # prefix the helper happens to look for
    return sorted(
        f.code
        for f in headers.analyze(_ex(present, url=_url(secure, host)))
        if f.code.startswith(("re-", "rt-"))
    )


def test_an_endpoint_the_browser_discards_is_the_defining_headers_defect():
    present = dict(CSP_REPORTS_NOWHERE, **{"reporting-endpoints": 'csp-ep="http://example.test/r"'})
    assert endpoint_codes(present) == ["re-endpoint-undeliverable"]
    # ...and the policy that named it is not also blamed for it
    assert group_codes(present) == []


def test_the_undeliverable_endpoint_is_named():
    present = {"reporting-endpoints": 'a="http://example.test/r", b="https://example.test/r"'}
    finding, = [f for f in headers.analyze(_ex(present)) if f.code == "re-endpoint-undeliverable"]
    assert finding.data == {"endpoints": ["a"], "partial": [], "delivered": []}
    assert "any browser" in headers.describe(finding)


def test_an_undeliverable_endpoint_nothing_references_is_still_reported():
    # the defect is in the definition, so it does not depend on being used
    assert endpoint_codes({"reporting-endpoints": 'a="http://example.test/r"'}) == [
        "re-endpoint-undeliverable"
    ]


def test_a_loopback_endpoint_is_one_some_browsers_drop():
    # The engines disagree -- Firefox delivers to it, Chromium does not -- and
    # this used to be left alone for that reason. Principle 8: a suppression
    # needs every browser, so the disagreement is the finding, at note. The
    # group stays defined, because some browser does define it.
    present = dict(CSP_REPORTS_NOWHERE, **{"reporting-endpoints": 'csp-ep="http://localhost:9000/r"'})
    assert endpoint_codes(present) == ["re-endpoint-undeliverable"]
    assert group_codes(present) == []
    (finding,) = [f for f in headers.analyze(_ex(present)) if f.code == "re-endpoint-undeliverable"]
    assert finding.data == {"endpoints": ["csp-ep"], "partial": ["csp-ep"], "delivered": []}
    sentence = headers.describe(finding)
    assert "not every browser" in sentence and "in some browsers" in sentence


def test_a_report_to_loopback_endpoint_is_one_some_browsers_drop():
    present = {"report-to": '{"group": "g", "max_age": 86400, "endpoints": [{"url": "http://127.0.0.1/r"}]}'}
    assert endpoint_codes(present) == ["rt-endpoint-undeliverable"]


def test_a_group_s_reach_is_its_best_endpoint_s():
    # Chromium's ProcessEndpointGroup skips a bad endpoint and drops the group
    # only when none is left; Firefox's Report-To loop `continue`s past one.
    # A group is delivered to if ANY endpoint is, so the loopback endpoint
    # carries this group to `some` whatever its sibling is. Second review,
    # Important 3 -- the first version took the worst endpoint and pinned it.
    present = {
        "report-to": '{"group": "g", "max_age": 86400, "endpoints": [{"url": "http://localhost/r"}, {"url": "http://example.test/r"}]}'
    }
    (finding,) = [f for f in headers.analyze(_ex(present)) if f.code == "rt-endpoint-undeliverable"]
    assert finding.data == {"endpoints": ["g"], "partial": ["g"], "delivered": []}


def test_a_dead_endpoint_beside_a_live_one_does_not_discard_the_group():
    present = {
        "report-to": '{"group": "g", "max_age": 86400, "endpoints": [{"url": "https://ok.example/r"}, {"url": "http://legacy.example/r"}]}'
    }
    (finding,) = [f for f in headers.analyze(_ex(present)) if f.code == "rt-endpoint-undeliverable"]
    assert finding.data == {"endpoints": ["g"], "partial": [], "delivered": ["g"]}
    sentence = headers.describe(finding)
    assert "discarded" not in sentence
    assert "still arrive" in sentence


def test_a_mixed_sentence_qualifies_each_group_separately():
    # one group nothing reaches, one some browsers reach: "discarded" must not
    # be said of the second without "in some browsers"
    present = {"reporting-endpoints": 'off="http://example.test/r", dev="http://localhost/r"'}
    (finding,) = [f for f in headers.analyze(_ex(present)) if f.code == "re-endpoint-undeliverable"]
    sentence = headers.describe(finding)
    assert "behind off is not a URL any browser delivers reports to, so anything reporting to that group is discarded" in sentence
    assert "behind dev is one not every browser delivers reports to, so in some browsers anything reporting to that group is discarded" in sentence


def test_report_to_resolves_no_relative_url_in_every_browser():
    # Firefox's ParseReportToHeader calls NS_NewURI with no base, so a path
    # fails there; Chromium resolves exactly one leading slash. A path is
    # Chromium-only under Report-To, and anything else relative is dropped by
    # both.
    assert response._delivery("/r", relative_resolves=False) == "some"
    assert response._delivery("r", relative_resolves=False) == "nowhere"
    assert response._delivery("//cdn.example/r", relative_resolves=False) == "nowhere"
    assert response._delivery("https://example.test/r", relative_resolves=False) == "everywhere"
    path = {"report-to": '{"group": "g", "max_age": 86400, "endpoints": [{"url": "/r"}]}'}
    (finding,) = [f for f in headers.analyze(_ex(path)) if f.code == "rt-endpoint-undeliverable"]
    assert finding.data == {"endpoints": ["g"], "partial": ["g"], "delivered": []}
    bare = {"report-to": '{"group": "g", "max_age": 86400, "endpoints": [{"url": "r"}]}'}
    (finding,) = [f for f in headers.analyze(_ex(bare)) if f.code == "rt-endpoint-undeliverable"]
    assert finding.data == {"endpoints": ["g"], "partial": [], "delivered": []}
    # ...and Reporting-Endpoints still resolves a path everywhere
    assert endpoint_codes(dict(CSP_REPORTS_NOWHERE, **{"reporting-endpoints": 'csp-ep="/reports"'})) == []


@pytest.mark.parametrize(
    "url,reach",
    [
        ("https://example.test/r", "everywhere"),
        ("wss://example.test/r", "everywhere"),
        ("/reports", "everywhere"),  # a path: both engines resolve it against the origin
        ("reports", "some"),  # Chromium resolves only a path with one leading slash
        ("//cdn.example/r", "some"),
        ("http://localhost:9000/r", "some"),  # trustworthy in Firefox, not cryptographic in Chromium
        ("http://[::1]:9000/r", "some"),
        ("http://127.0.0.2/r", "some"),
        ("ws://localhost/r", "some"),
        ("http://example.test/r", "nowhere"),
        ("ws://example.test/r", "nowhere"),
        ("mailto:reports@example.test", "nowhere"),  # absolute, with a scheme nothing delivers to
        ("localhost:9000/r", "nowhere"),  # a URL whose scheme is `localhost`, in both engines
    ],
)
def test_where_a_reporting_endpoint_is_delivered_to(url, reach):
    assert response._delivery(url) == reach


# -- the whole header is void on a plaintext response -------------------------
# Reporting API step 1: "Abort these steps if response's HTTPS state is not
# 'modern', and the origin of response's url is not potentially trustworthy."
# So every group it defines is undefined -- which is one fact about the header,
# not four about the policies that named its groups.


def test_reporting_is_ineffective_on_a_plaintext_response():
    present = dict(CSP_REPORTS_NOWHERE, **{"reporting-endpoints": 'csp-ep="https://example.test/r"'})
    assert endpoint_codes(present, secure=False, host="example.test") == ["re-ineffective"]
    # the policy naming the group is not blamed for the response's scheme
    assert group_codes(present) == []


def test_reporting_over_plaintext_loopback_is_left_alone():
    # a loopback origin is potentially trustworthy, so the header applies
    present = {"reporting-endpoints": 'csp-ep="https://example.test/r"'}
    assert endpoint_codes(present, secure=False, host="localhost") == []


def test_a_secure_response_is_not_told_its_reporting_is_ineffective():
    present = {"reporting-endpoints": 'csp-ep="https://example.test/r"'}
    assert endpoint_codes(present, secure=True, host="example.test") == []


# -- an unparseable URL is UNKNOWN, not plaintext ------------------------------
# secure used to be two-valued: "" from a URL that would not parse read as
# known plaintext, and a correctly configured HTTPS response whose URL merely
# failed to parse was told its reporting was void -- a false positive on a
# correct configuration, from an input nobody supplied. The two headers below
# reuse the exact values DEFINED_ENDPOINT and LEGACY_DEFINED already exercise
# individually, combined so one test can pin both re- and rt-ineffective.

REPORTING_HEADERS_FIXTURE = {
    "reporting-endpoints": 'csp-ep="https://example.test/r"',
    "report-to": '{"group":"g","endpoints":[{"url":"https://example.test/r"}]}',
}


def test_an_unparseable_url_does_not_call_reporting_ineffective():
    codes = {f.code for f in headers.analyze(_ex(REPORTING_HEADERS_FIXTURE, url="::::"))}
    assert "re-ineffective" not in codes
    assert "rt-ineffective" not in codes


def test_an_unparseable_url_does_not_demand_hsts():
    codes = {f.code for f in headers.analyze(_ex({}, url="::::"))}
    assert "hsts-missing" not in codes


def test_a_plaintext_url_still_calls_reporting_ineffective():
    # The abstention above must apply to UNKNOWN only. Over http a browser
    # really does not read these, and that finding has to survive the fix.
    codes = {
        f.code
        for f in headers.analyze(_ex(REPORTING_HEADERS_FIXTURE, url="http://example.com/"))
    }
    assert "re-ineffective" in codes
    assert "rt-ineffective" in codes


# -- Report-To, the predecessor, still defines groups -------------------------
# It is deprecated in favour of Reporting-Endpoints and BCD marks it so, but
# both engines still parse and honour it -- Chromium reporting_service.cc:250,
# Firefox ReportingHeader.cpp:211. A response that defines its groups only this
# way is configured correctly, so reading only Reporting-Endpoints invents a
# defect where there is none.


def test_a_group_defined_by_report_to_is_defined():
    present = dict(
        CSP_REPORTS_NOWHERE,
        **{"report-to": '{"group":"csp-ep","max_age":10886400,'
                        '"endpoints":[{"url":"https://example.test/r"}]}'},
    )
    assert group_codes(present) == []


def test_report_to_without_a_group_name_defines_the_default_group():
    present = {
        "content-security-policy": "default-src 'none'; report-to default",
        "report-to": '{"max_age":10886400,"endpoints":[{"url":"https://example.test/r"}]}',
    }
    assert group_codes(present) == []


def test_several_report_to_groups_are_all_defined():
    present = {
        "content-security-policy": "default-src 'none'; report-to b",
        "report-to": '{"group":"a","endpoints":[{"url":"https://example.test/a"}]},'
                     '{"group":"b","endpoints":[{"url":"https://example.test/b"}]}',
    }
    assert group_codes(present) == []


def test_an_unreadable_report_to_earns_the_benefit_of_the_doubt():
    # it may well define the group; claiming otherwise is the false positive
    # this package exists to avoid
    present = dict(CSP_REPORTS_NOWHERE, **{"report-to": "not json at all"})
    assert group_codes(present) == []


def test_a_report_to_that_defines_some_other_group_still_leaves_this_one_undefined():
    present = dict(
        CSP_REPORTS_NOWHERE,
        **{"report-to": '{"group":"other","endpoints":[{"url":"https://example.test/r"}]}'},
    )
    assert group_codes(present) == ["csp-report-to-undefined"]


# -- syntax of the definitions themselves --------------------------------------
# Whether an endpoint answers is an active question and out of scope. Whether
# the header that declares it is well formed is not: both engines drop a
# Reporting-Endpoints header whose dictionary will not parse -- Firefox
# `SFV::ParseDict(...); if (!dict.IsValid()) return 0;`, Chromium
# ParseDictionary returning nullopt -- and structured field keys are lowercase
# by grammar (RFC 9651: key = ( lcalpha / "*" ) *( lcalpha / DIGIT / "_" / "-"
# / "." / "*" )).


def test_an_uppercase_key_voids_the_whole_header():
    assert endpoint_codes({"reporting-endpoints": 'CSP-EP="https://example.test/r"'}) == [
        "re-invalid"
    ]


def test_a_key_with_a_forbidden_character_voids_the_whole_header():
    assert endpoint_codes({"reporting-endpoints": 'csp ep="https://example.test/r"'}) == [
        "re-invalid"
    ]


def test_the_keys_the_grammar_allows_are_left_alone():
    present = {"reporting-endpoints": 'csp-ep_1.a="https://example.test/r", *b="https://example.test/s"'}
    assert endpoint_codes(present) == []


def test_a_policy_naming_a_group_in_a_void_header_is_not_blamed_for_it():
    # the defect is the header's, and reporting it against every policy that
    # named one of its groups would be the same fact up to four times
    present = dict(CSP_REPORTS_NOWHERE, **{"reporting-endpoints": 'CSP-EP="https://example.test/r"'})
    assert group_codes(present) == []


# -- Report-To gets the same treatment ----------------------------------------
# Deprecated is not unhonoured: both engines still read it, and Chromium runs
# its endpoints through the very same ProcessEndpointURLString.


def test_a_report_to_endpoint_the_browser_discards_is_reported():
    present = {"report-to": '{"group":"g","endpoints":[{"url":"http://example.test/r"}]}'}
    assert endpoint_codes(present) == ["rt-endpoint-undeliverable"]


def test_a_report_to_that_is_not_json_is_reported():
    assert endpoint_codes({"report-to": "not json at all"}) == ["rt-invalid"]


def test_a_well_formed_report_to_is_left_alone():
    present = {"report-to": '{"group":"g","endpoints":[{"url":"https://example.test/r"}]}'}
    assert endpoint_codes(present) == []


def test_report_to_is_ineffective_on_a_plaintext_response():
    present = {"report-to": '{"group":"g","endpoints":[{"url":"https://example.test/r"}]}'}
    assert endpoint_codes(present, secure=False, host="example.test") == ["rt-ineffective"]


def test_report_to_is_inventoried_but_never_reported_missing():
    inventory = headers.inventory(_ex({"report-to": '{"group":"g","endpoints":[]}'}))
    assert "Report-To" in inventory["security"]
    assert "Report-To" not in headers.inventory(_ex({}))["missing"]


def test_reporting_endpoints_is_inventoried_when_present():
    inventory = headers.inventory(_ex({"reporting-endpoints": 'csp-ep="https://example.test/r"'}))
    assert "Reporting-Endpoints" in inventory["security"]


def test_reporting_endpoints_is_never_reported_missing():
    # a response that configures no reporting is the ordinary state of the web,
    # so its absence is not a gap and must reach neither list nor finding
    inventory = headers.inventory(_ex({}))
    assert "Reporting-Endpoints" not in inventory["missing"]
    assert not [f for f in headers.analyze(_ex({})) if f.header == "Reporting-Endpoints"]


# ---------------------------------------------------------------------------
# Analysed but never demanded
# ---------------------------------------------------------------------------
# Six headers that had findings and appeared in no inventory table at all --
# the same oversight CORS_HEADERS closed on 2026-08-21, and worse, because a
# *correctly configured* Integrity-Policy raises no finding either, so the
# response sent it and the report showed no trace of it anywhere. They are
# inventoried on the reporting/CORS terms: visible when present, never reported
# absent, and out of SECURITY_HEADERS so no `-missing` code is minted.

PRESENT_ONLY_RESPONSE = {
    "clear-site-data": '"cookies"',
    "integrity-policy": "blocked-destinations=(script)",
    "content-security-policy-report-only": "default-src 'none'",
    "cross-origin-opener-policy-report-only": "same-origin",
    "cross-origin-embedder-policy-report-only": "require-corp",
    "integrity-policy-report-only": "blocked-destinations=(script)",
}


def test_headers_analysed_but_never_demanded_are_inventoried():
    inventory = headers.inventory(_ex(PRESENT_ONLY_RESPONSE))
    assert inventory["security"] == {
        "Clear-Site-Data": '"cookies"',
        "Integrity-Policy": "blocked-destinations=(script)",
        "Content-Security-Policy-Report-Only": "default-src 'none'",
        "Cross-Origin-Embedder-Policy-Report-Only": "require-corp",
        "Cross-Origin-Opener-Policy-Report-Only": "same-origin",
        "Integrity-Policy-Report-Only": "blocked-destinations=(script)",
    }


def test_none_of_them_is_ever_reported_missing():
    """The trap this arrangement exists to avoid.

    SECURITY_HEADERS is read three times, and the third read is
    _report_missing. Putting Integrity-Policy there to get it inventoried would
    mint an `ip-missing` firing on very nearly every site on the web, which is
    principle 4 -- so it is inventoried and not demanded.
    """
    missing = headers.inventory(_ex({}))["missing"]
    for name in ("Clear-Site-Data", "Integrity-Policy"):
        assert name not in missing
    assert not [name for name in missing if name.endswith("-Report-Only")]


def test_a_response_omitting_them_raises_no_finding_about_them():
    codes = {f.code for f in headers.analyze(_ex({}))}
    assert not [c for c in codes if c in ("csd-missing", "ip-missing")]
    assert not [c for c in codes if c.endswith("-ro-unenforced")]


def test_a_valid_integrity_policy_leaves_a_trace_in_the_report():
    """It raised no finding and sat in no table, so the report said nothing.

    A reader could not tell this response from one that never sent the header.
    That is principle 2 -- inventories are facts -- failing by omission.
    """
    document = headers.report(_ex({"integrity-policy": "blocked-destinations=(script)"}))
    assert not [
        f for f in document["response"]["findings"] if f["header"] == "Integrity-Policy"
    ]
    assert (
        document["response"]["inventory"]["security"]["Integrity-Policy"]
        == "blocked-destinations=(script)"
    )


def test_content_type_is_deliberately_in_no_inventory():
    """The one header a finding can name that no table carries, on purpose.

    It is analysed -- for the charset parameter alone -- so `information` and
    `caching` cannot take it, both meaning "never analysed". And it is not a
    security header: OWASP's 250 000-domain corpus tracks 17 names and
    `content-type` is not among them. A seventh inventory key was designed and
    deferred until a second such header exists; CLAUDE.md carries the trigger.
    """
    inventory = headers.inventory(_ex({"content-type": "text/html"}))
    assert not [table for table in inventory.values() if "Content-Type" in table]


# ---------------------------------------------------------------------------
# The CORS family in the inventory
# ---------------------------------------------------------------------------
# Same shape as the reporting pair, and for the same reason: a response that
# shares nothing cross-origin is the ordinary state of the web, so an absent
# Access-Control-Allow-Origin is not a gap. Sharing is nonetheless the whole
# subject of these headers, so what a response does say has to be visible.

CORS_RESPONSE = {
    "access-control-allow-origin": "https://a.test",
    "access-control-allow-credentials": "true",
    "access-control-allow-methods": "GET, POST",
    "access-control-allow-headers": "content-type",
    "access-control-expose-headers": "x-total-count",
    "access-control-max-age": "600",
}


def test_the_cors_family_is_inventoried_when_present():
    inventory = headers.inventory(_ex(CORS_RESPONSE))
    assert inventory["security"] == {
        "Access-Control-Allow-Origin": "https://a.test",
        "Access-Control-Allow-Credentials": "true",
        "Access-Control-Allow-Methods": "GET, POST",
        "Access-Control-Allow-Headers": "content-type",
        "Access-Control-Expose-Headers": "x-total-count",
        "Access-Control-Max-Age": "600",
    }


def test_no_cors_header_is_ever_reported_missing():
    missing = headers.inventory(_ex({}))["missing"]
    assert not [name for name in missing if name.startswith("Access-Control-")]


def test_a_response_sharing_nothing_raises_no_cors_finding():
    assert not [
        f for f in headers.analyze(_ex({})) if f.header.startswith("Access-Control-")
    ]


def test_the_cors_inventory_does_not_judge_what_it_lists():
    # principle 2: the inventory reports the value, the finding judges it, and
    # a wildcard shared with credentials is still inventoried verbatim
    inventory = headers.inventory(_ex(WILDCARD_WITH_CREDENTIALS))
    assert inventory["security"]["Access-Control-Allow-Origin"] == "*"


def test_the_whole_loopback_range_keeps_its_group_defined():
    # potentially trustworthy is 127.0.0.0/8, not just 127.0.0.1
    present = dict(CSP_REPORTS_NOWHERE, **{"reporting-endpoints": 'csp-ep="http://127.0.0.2/r"'})
    assert group_codes(present) == []
    assert endpoint_codes(present) == ["re-endpoint-undeliverable"]


@pytest.mark.parametrize("host", [
    "::1", "[::1]",                 # the two spellings the callers disagree about
    "0:0:0:0:0:0:0:1",              # the same address written out in full
    "::ffff:127.0.0.1",             # IPv4-mapped: NOT is_loopback in the stdlib
    "::ffff:7f00:1",                # the same, in hex
    "127.0.0.1", "127.0.0.2", "127.255.255.255",   # the whole of 127.0.0.0/8
    "localhost", "sub.localhost",
])
def test_every_loopback_spelling_is_trustworthy(host):
    # One predicate, four callers, and no two of them spell an address the same
    # way. Chromium's IsLocalhost accepts all of these, and an IPv4-mapped
    # address needs asking separately because the stdlib's is_loopback tests
    # ::1 exactly.
    assert response._is_loopback(host)


@pytest.mark.parametrize("host", [
    "128.0.0.1", "8.8.8.8", "example.com", "localhost.evil.com", "",
    "127.999.999.999",              # not an address at all; the old octet test said yes
    "\u0661.\u0662.\u0663.\u0664",  # Arabic-Indic digits: str.isdigit() said yes
])
def test_a_non_loopback_host_is_not_trustworthy(host):
    assert not response._is_loopback(host)


def test_a_bracketed_ipv6_loopback_endpoint_keeps_its_group_defined():
    # the port comes off after the closing bracket, not at the first colon
    present = dict(CSP_REPORTS_NOWHERE, **{"reporting-endpoints": 'csp-ep="http://[::1]:9000/r"'})
    assert group_codes(present) == []
    assert endpoint_codes(present) == ["re-endpoint-undeliverable"]


def test_the_ipv6_loopback_is_trustworthy_without_its_brackets():
    # exchange.host() is urlsplit().hostname, which strips the brackets, so
    # `_is_loopback` has to answer for both spellings: the test above passes
    # the bracketed form _delivers() rebuilds by hand, and this one passes the
    # bracketless form every other caller has. Testing only `[::1]` made a
    # correct cookie on http://[::1]:8000/ raise two false errors -- Secure
    # over "plaintext" and a violated __Secure- prefix (final review, C1).
    present = {"Set-Cookie": ["__Secure-sid=abc; Secure; HttpOnly; SameSite=Lax"]}
    codes = {f.code for f in headers.analyze(_ex(present, url="http://[::1]:8000/"))}
    assert not [code for code in codes if code.startswith("cookie-")]


def test_a_path_endpoint_is_delivered_to_everywhere():
    # both engines resolve a path with one leading slash against the origin
    present = dict(CSP_REPORTS_NOWHERE, **{"reporting-endpoints": 'csp-ep="/reports"'})
    assert group_codes(present) == []
    assert endpoint_codes(present) == []


def test_a_relative_endpoint_without_a_leading_slash_is_one_some_browsers_drop():
    # Firefox resolves it against the document; Chromium's IsAbsolutePath()
    # wants exactly one leading slash and drops the rest as not a URL
    present = dict(CSP_REPORTS_NOWHERE, **{"reporting-endpoints": 'csp-ep="reports"'})
    assert group_codes(present) == []
    assert endpoint_codes(present) == ["re-endpoint-undeliverable"]


def test_a_comma_inside_a_quoted_url_does_not_invent_a_group():
    present = {
        "content-security-policy": "default-src 'none'; report-to b",
        "reporting-endpoints": 'csp-ep="https://example.test/r?a=1,b=2"',
    }
    assert group_codes(present) == ["csp-report-to-undefined"]


# -- repeated CSP ------------------------------------------------------------
# Each policy carries its own report-to, and a browser enforces every policy,
# so a group undefined for one policy is that policy's reports going nowhere
# whatever its siblings say. Any policy counts, as with the syntax codes.


def test_any_policy_reporting_nowhere_counts():
    present = {
        "content-security-policy": [
            "default-src 'none'; report-to good",
            "default-src 'none'; report-to bad",
        ],
        "reporting-endpoints": 'good="https://example.test/r"',
    }
    finding = next(f for f in headers.analyze(_ex(present)) if f.code == "csp-report-to-undefined")
    assert finding.data == {"groups": ["bad"]}


def test_repeated_headers_that_disagree_earn_nothing():
    # no specification says which COOP wins, so nothing can be concluded
    present = {
        "cross-origin-opener-policy": [
            'same-origin; report-to="a"',
            'same-origin; report-to="b"',
        ]
    }
    assert group_codes(present) == []


def test_report_only_findings_come_out_in_table_order():
    once = unenforced_codes(REPORT_ONLY_ONLY)
    assert once == unenforced_codes(REPORT_ONLY_ONLY)


# ---------------------------------------------------------------------------
# Repeated headers
# ---------------------------------------------------------------------------
# A browser enforces every Content-Security-Policy a response carries: a
# resource must satisfy all of them, so the effective policy is their
# intersection. Reporting each in isolation would call a directive missing that
# a sibling policy sets.

COVERS_DEFAULT = "default-src 'self'; base-uri 'none'"
COVERS_FRAMING = "frame-ancestors 'none'"
AIRTIGHT = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"


def csp_codes(*policies):
    return sorted(
        f.code
        for f in headers.analyze(_ex({"content-security-policy": list(policies)}))
        if f.code.startswith("csp-")
    )


def csp_findings(*policies):
    return [
        f
        for f in headers.analyze(_ex({"content-security-policy": list(policies)}))
        if f.code.startswith("csp-")
    ]


# What a policy does NOT say is the third state the combiner has to know about.
# A directive absent from a policy, with no default-src to fall back on, does
# not restrict that resource type at all -- so a policy silent about script
# permits inline script rather than blocking it, and reading silence as a block
# suppresses weaknesses a browser would allow. `_sources()` returning None is
# exactly that test, which is why no table of "default values" is needed: CSP
# has no such thing, only the default-src fallback and then no restriction.


def test_a_policy_silent_about_script_does_not_block_inline_script():
    # policy 2 names no script directive and no default-src, so a browser
    # still runs inline script: the weakness survives the intersection
    assert "csp-unsafe-inline" in csp_codes("script-src 'unsafe-inline'", "img-src 'self'")


def test_a_policy_that_really_restricts_script_still_suppresses_the_weakness():
    # the guard on the test above: default-src 'none' DOES constrain script
    permissive = "script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
    assert "csp-unsafe-inline" not in csp_codes(permissive, AIRTIGHT)


# The other half: a claim has to name what it is about, or two policies that
# are permissive about different things read as agreeing about one thing.

STRICT = "base-uri 'none'; frame-ancestors 'none'; object-src 'none'"


def test_a_wildcard_each_policy_puts_in_a_different_directive_is_not_effective():
    # script must satisfy both ('self' wins), and so must img: no wildcard
    # survives the intersection, so reporting one is a false positive
    a = "script-src *; img-src 'self'; " + STRICT
    b = "script-src 'self'; img-src *; " + STRICT
    assert "csp-wildcard" not in csp_codes(a, b)


def test_a_wildcard_every_policy_permits_in_the_same_directive_is_effective():
    a = "script-src *; img-src 'self'; " + STRICT
    b = "script-src *; img-src 'self'; " + STRICT
    wildcard = [f for f in csp_findings(a, b) if f.code == "csp-wildcard"]
    assert [f.data["directives"] for f in wildcard] == [["script-src"]]


def test_a_claim_a_sibling_policy_is_silent_about_survives():
    # policy 1 says nothing about script, so its wildcard is effective too,
    # and both directives belong in the surviving finding
    a = "img-src *; " + STRICT
    b = "img-src *; script-src *; " + STRICT
    wildcard = [f for f in csp_findings(a, b) if f.code == "csp-wildcard"]
    assert [sorted(f.data["directives"]) for f in wildcard] == [["img-src", "script-src"]]


def test_every_combinable_csp_code_says_which_directive_it_is_about():
    """The claim table's bijection with what the analyser can emit.

    A code that is neither a syntax defect nor able to name its directive
    cannot be intersected at all: the combiner would have to ask whether a
    sibling policy constrains something the claim never identified.
    """
    for name, value, _ in ANALYZER_CASES:
        if name.lower() != "content-security-policy":
            continue
        for finding in response._analyze_header(name, value):
            if finding.code in csp.CSP_SYNTAX_CODES:
                continue
            # asked of the resolver rather than of one table, so a code that
            # carries its directives under a key of its own still counts
            named = csp._claim_directives(finding)
            assert named, finding.code
            assert set(named) <= csp.CSP_DIRECTIVES, (finding.code, named)


def test_no_directive_is_declared_for_a_csp_code_that_cannot_be_emitted():
    assert set(csp.CSP_CODE_DIRECTIVE) <= {f.code for f in _emitted()}


def test_a_gap_one_policy_leaves_and_another_closes_is_not_a_gap():
    # each alone looks deficient; together they cover everything
    assert csp_codes(COVERS_DEFAULT) == ["csp-no-frame-ancestors"]
    assert csp_codes(COVERS_FRAMING) == ["csp-no-base-uri", "csp-no-default-src", "csp-no-object-src"]
    assert csp_codes(COVERS_DEFAULT, COVERS_FRAMING) == []


def test_a_weakness_only_one_policy_permits_is_not_effective():
    # the strict policy still blocks inline script, so nothing runs
    permissive = "script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
    assert "csp-unsafe-inline" in csp_codes(permissive)
    assert "csp-unsafe-inline" not in csp_codes(permissive, AIRTIGHT)


def test_a_weakness_every_policy_permits_is_effective():
    permissive = "script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
    assert "csp-unsafe-inline" in csp_codes(permissive, permissive)


def test_a_syntax_defect_in_any_policy_is_real():
    # the text is broken whatever a sibling policy says
    broken = "script-src 'self' object-src 'none'"
    assert "csp-missing-semicolon" in csp_codes(broken, AIRTIGHT)


def test_one_policy_is_still_judged_alone():
    assert csp_codes(AIRTIGHT) == []
    assert csp_codes("default-src 'self'") == ["csp-no-base-uri", "csp-no-frame-ancestors"]


# One header line may carry several policies, comma-separated -- CSP3's
# serialized-policy-list. Both engines split before parsing: Chromium's
# ParseContentSecurityPolicies (services/network/public/cpp/
# content_security_policy/content_security_policy.cc) walks SplitAndTrim(value,
# ","), and Firefox's CSP_AppendCSPFromHeader (dom/security/nsCSPUtils.cpp)
# tokenizes on ',' for the same stated reason. Reading the line as one policy
# lands the next policy's directive name in the previous policy's source list.


def test_a_comma_separated_policy_list_is_read_as_several_policies():
    assert csp_codes("%s, %s" % (COVERS_DEFAULT, COVERS_FRAMING)) == []


def test_a_joined_policy_list_says_what_the_same_policies_in_two_headers_say():
    joined = "%s, %s" % (COVERS_DEFAULT, COVERS_FRAMING)
    assert csp_codes(joined) == csp_codes(COVERS_DEFAULT, COVERS_FRAMING)


def test_a_weakness_one_policy_of_a_joined_list_permits_is_not_effective():
    # the same conjunctive rule as two headers: the strict policy still blocks it
    permissive = "script-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"
    assert "csp-unsafe-inline" not in csp_codes("%s, %s" % (permissive, AIRTIGHT))


def test_a_joined_policy_list_does_not_invent_an_invalid_keyword():
    # the shape forms.gle sends: 'self',script-src was read as one source
    assert "csp-invalid-keyword" not in csp_codes("worker-src 'self',script-src 'none'")


def test_a_joined_policy_list_does_not_invent_a_missing_semicolon():
    # a comma IS the separator here, so nothing is missing
    assert "csp-missing-semicolon" not in csp_codes("%s, %s" % (COVERS_DEFAULT, COVERS_FRAMING))


def test_empty_policies_in_a_list_are_ignored():
    assert csp_codes("%s,, %s," % (COVERS_DEFAULT, COVERS_FRAMING)) == []


def test_a_header_naming_no_policy_at_all_still_reports_what_it_fails_to_cover():
    # `Content-Security-Policy:` with nothing in it protects nothing, and
    # csp-missing cannot fire because the header IS present. Reading the value
    # as zero policies would leave a response carrying a useless CSP header and
    # no finding of any kind, which is the one outcome worse than the misparse.
    assert csp_codes("") == [
        "csp-no-base-uri",
        "csp-no-default-src",
        "csp-no-frame-ancestors",
        "csp-no-object-src",
    ]


def test_a_header_of_nothing_but_empty_elements_says_what_an_empty_one_says():
    # and no csp-unknown-directive: a bare comma is a separator, not a directive
    assert csp_codes(",") == csp_codes("")


def test_a_comma_inside_a_report_uri_splits_the_way_a_browser_splits_it():
    # NOT a false positive, however much it looks like one: both engines split
    # on every comma at this layer, so a report-uri carrying one really does
    # break the policy in a browser too, and the second half is not a directive.
    assert "csp-unknown-directive" in csp_codes("default-src 'none'; report-uri /r?a=1,b=2")


def test_frame_ancestors_in_a_later_policy_of_a_list_suppresses_missing_xfo():
    # _frame_ancestors_covers() reads raw values of its own, so the split has
    # to reach it too -- otherwise the sideways effect of the misparse survives.
    assert framing_codes({"content-security-policy": "default-src 'none', frame-ancestors 'none'"}) == []


def test_a_report_to_group_named_in_a_later_policy_of_a_list_is_seen():
    # _csp_report_to_groups() is the other raw-value reader, and the misparse
    # hides the group entirely rather than mangling it: no group is named, so
    # nothing can be undefined and a policy reporting nowhere passes unnoticed.
    present = {"content-security-policy": "default-src 'none', report-to csp"}
    assert group_codes(present) == ["csp-report-to-undefined"]


def test_a_report_to_group_defined_elsewhere_is_still_not_reported():
    present = {
        "content-security-policy": "default-src 'none', report-to csp",
        "reporting-endpoints": 'csp="https://example.test/r"',
    }
    assert group_codes(present) == []


def test_a_repeated_header_names_each_distinct_defect():
    # Identity is (header, code, data), so two bad values are two facts. It was
    # (header, code) while a finding carried prose, which collapsed these into
    # one -- and would collapse two cookies missing Secure into one as well.
    findings = [
        f
        for f in headers.analyze(_ex({"x-frame-options": ["ALLOWALL", "NONSENSE"]}))
        if f.code == "xfo-invalid"
    ]
    assert [f.data["value"] for f in findings] == ["ALLOWALL", "NONSENSE"]


def test_a_repeated_header_still_names_an_identical_defect_once():
    codes = [f.code for f in headers.analyze(_ex({"x-frame-options": ["ALLOWALL", "ALLOWALL"]}))]
    assert codes.count("xfo-invalid") == 1


# ---------------------------------------------------------------------------
# Building the mapping
# ---------------------------------------------------------------------------


def test_parse_headers_keeps_every_value_of_a_repeated_header():
    # the mistake this exists to prevent: a dict comprehension over these pairs
    # keeps only the last, and the last is not the whole policy
    pairs = [("Content-Security-Policy", COVERS_DEFAULT),
             ("Content-Security-Policy", COVERS_FRAMING),
             ("Server", "nginx")]
    assert headers.parse_headers(pairs) == {
        "content-security-policy": [COVERS_DEFAULT, COVERS_FRAMING],
        "server": ["nginx"],
    }


def test_parse_raw_headers_reads_a_block_off_the_wire():
    raw = (b"HTTP/1.1 200 OK\r\n"
           b"Content-Security-Policy: " + COVERS_DEFAULT.encode() + b"\r\n"
           b"Content-Security-Policy: " + COVERS_FRAMING.encode() + b"\r\n"
           b"Server: nginx\r\n\r\n<html>body is not a header</html>")
    assert headers.parse_raw_headers(raw) == {
        "content-security-policy": [COVERS_DEFAULT, COVERS_FRAMING],
        "server": ["nginx"],
    }


def test_parse_raw_headers_accepts_a_block_with_no_status_line():
    assert headers.parse_raw_headers("Server: nginx\r\n\r\n") == {"server": ["nginx"]}


def test_normalize_still_takes_a_plain_string_per_header():
    # The property this test used to guard through analyze_all() is really
    # _normalize()'s own contract, not analyze()'s: mapping() (what analyze()
    # and inventory() build their `present` from) takes (name, value) PAIRS,
    # so there is no plain-string-vs-list choice left at that layer -- every
    # path into _normalize() via _filter_headers now arrives pre-listed by
    # mapping(), which would let this branch go untested if the old test were
    # simply migrated onto _ex() (a caller with one string value per header
    # should not have to wrap it, and _ex() would silently do that wrapping
    # for it, testing the test helper rather than the package). So this tests
    # _normalize() directly instead of retiring the property outright.
    assert message._normalize({"X-Content-Type-Options": "sniff"}) == {
        "x-content-type-options": ["sniff"]
    }


# ---------------------------------------------------------------------------
# Illegally repeated headers
# ---------------------------------------------------------------------------
# The RFCs say what a client does with a header that may recur, and nothing
# about one that may not. Browsers mostly take the last, but that is habit, not
# specification -- and a header sent twice is a signal in itself.


def duplicate_findings(present):
    return sorted(
        f.header for f in headers.analyze(_ex(present)) if f.code == "duplicate-headers"
    )


def test_a_header_repeated_without_a_rule_for_it_is_reported():
    assert duplicate_findings({"x-frame-options": ["DENY", "ALLOWALL"]}) == ["x-frame-options"]


def test_repeating_a_header_defined_to_repeat_is_not_reported():
    # several policies are a feature: a browser enforces every one of them
    assert duplicate_findings({"content-security-policy": ["default-src 'none'", "frame-ancestors 'none'"]}) == []
    assert duplicate_findings({"set-cookie": ["a=1", "b=2"]}) == []


def test_identical_values_still_count_as_repeated():
    # the response is still one no specification describes
    assert duplicate_findings({"x-frame-options": ["DENY", "DENY"]}) == ["x-frame-options"]


def test_each_illegally_repeated_header_gets_its_own_finding():
    # every Finding names the header it is about, so a consumer grouping by
    # header files each one correctly
    assert duplicate_findings({
        "x-frame-options": ["DENY", "DENY"],
        "referrer-policy": ["no-referrer", "unsafe-url"],
    }) == ["referrer-policy", "x-frame-options"]


# ---------------------------------------------------------------------------
# Ambiguity and the cross-header checks
# ---------------------------------------------------------------------------


def framing_verdict(present):
    return sorted(
        f.code for f in headers.analyze(_ex(present))
        if "frame" in f.code or f.code.startswith("xfo")
    )


def test_a_second_policy_that_restricts_framing_covers_the_missing_xfo():
    # regression: the check read only the first policy, so this reported
    # xfo-missing although framing is restricted
    present = {"content-security-policy": ["default-src 'self'; base-uri 'none'",
                                           "frame-ancestors 'none'"]}
    assert framing_verdict(present) == []


def test_a_contradictory_xfo_earns_no_suppression():
    # regression: the first value was DENY, so the CSP gap was suppressed on the
    # strength of a header clients disagree about and several discard
    present = {"x-frame-options": ["DENY", "ALLOWALL"],
               "content-security-policy": "default-src 'none'; base-uri 'none'"}
    assert "csp-no-frame-ancestors" in framing_verdict(present)


def test_a_header_repeated_with_one_value_is_not_ambiguous():
    present = {"x-frame-options": ["DENY", "DENY"],
               "content-security-policy": "default-src 'none'; base-uri 'none'"}
    assert "csp-no-frame-ancestors" not in framing_verdict(present)


# ---------------------------------------------------------------------------
# HSTS that covers a cookie de-escalates cookie-no-secure
# ---------------------------------------------------------------------------

HSTS = "max-age=31536000"
HSTS_SUB = HSTS + "; includeSubDomains"


def _no_secure(present, url="https://example.com/", preload=None):
    """cookie-no-secure findings, against the preload list given -- None is the
    package being absent. Never the real one: hstspreload may be installed, and
    a test that passes because example.com happens not to be preloaded passes
    by luck."""
    with mock.patch.object(hsts, "hstspreload", preload):
        return [f for f in headers.analyze(_ex(present, url=url)) if f.code == "cookie-no-secure"]


def _is_mitigated(finding):
    return headers.level_of(finding) == "note" and finding.data.get("mitigations") == ["hsts"]


@pytest.mark.parametrize(
    "cookie,hsts_value,mitigated",
    [
        ("sid=x", HSTS, True),  # host-only: a browser holding it got the policy with it
        ("sid=x", HSTS_SUB, True),
        ("sid=x; Domain=example.com", HSTS, False),  # sent to siblings this policy does not cover
        ("sid=x; Domain=example.com", HSTS_SUB, True),  # the response came from D itself
        ("sid=x; Domain=.Example.COM", HSTS_SUB, True),  # normalised
        ("sid=x", "max-age=600", False),  # a short max-age covers nothing
        ("sid=x", "max-age=0", False),
        ("sid=x", "max-age=abc", False),
    ],
)
def test_hsts_coverage_cells(cookie, hsts_value, mitigated):
    (finding,) = _no_secure({"Set-Cookie": [cookie], "Strict-Transport-Security": hsts_value})
    assert _is_mitigated(finding) is mitigated
    if not mitigated:
        assert headers.level_of(finding) == "warning"
        assert "mitigations" not in finding.data


def test_a_parent_domain_is_covered_only_by_preload():
    present = {"Set-Cookie": ["sid=x; Domain=example.com"], "Strict-Transport-Security": HSTS_SUB}
    url = "https://www.example.com/"
    (finding,) = _no_secure(present, url)
    assert not _is_mitigated(finding)
    (finding,) = _no_secure(present, url, FakePreloadList(response.PRELOAD_PROBE_LABEL + ".example.com"))
    assert _is_mitigated(finding)
    (finding,) = _no_secure(present, url, FakePreloadList("example.com"))  # preloaded without its subtree
    assert not _is_mitigated(finding)


def test_a_non_ascii_domain_is_asked_about_in_its_ascii_form():
    present = {"Set-Cookie": ["sid=x; Domain=bücher.example"], "Strict-Transport-Security": HSTS_SUB}
    covering = FakePreloadList(response.PRELOAD_PROBE_LABEL + ".xn--bcher-kva.example")
    (finding,) = _no_secure(present, "https://www.bücher.example/", covering)
    assert _is_mitigated(finding)


def test_a_domain_that_will_not_encode_is_not_covered():
    with mock.patch.object(hsts, "hstspreload", FakePreloadList()):
        assert response._hsts_covers({"strict-transport-security": [HSTS_SUB]}, True, "www.example", "a..example") is False


@pytest.mark.parametrize("url", ["https://192.0.2.1/", "https://[2001:db8::1]/"])
def test_an_ip_host_is_never_covered(url):
    (finding,) = _no_secure({"Set-Cookie": ["sid=x"], "Strict-Transport-Security": HSTS}, url)
    assert not _is_mitigated(finding)


def test_plaintext_is_never_covered():
    (finding,) = _no_secure({"Set-Cookie": ["sid=x"], "Strict-Transport-Security": HSTS}, "http://example.com/")
    assert not _is_mitigated(finding)


def test_a_misspelt_secure_stays_an_error():
    (finding,) = _no_secure({"Set-Cookie": ["sid=x; Secrue"], "Strict-Transport-Security": HSTS})
    assert headers.level_of(finding) == "error"
    assert "mitigations" not in finding.data


def test_a_name_with_one_uncovered_cookie_is_not_mitigated():
    present = {"Set-Cookie": ["sid=x", "sid=y; Domain=example.com"], "Strict-Transport-Security": HSTS}
    assert not any(_is_mitigated(f) for f in _no_secure(present))


def test_repeated_disagreeing_hsts_covers_nothing():
    present = {"Set-Cookie": ["sid=x"], "Strict-Transport-Security": [HSTS, "max-age=63072000"]}
    (finding,) = _no_secure(present)
    assert not _is_mitigated(finding)


def test_a_mitigated_cookie_does_not_claim_plaintext_exposure():
    (finding,) = _no_secure({"Set-Cookie": ["sid=x"], "Strict-Transport-Security": HSTS})
    sentence = headers.describe(finding)
    assert "will send it over plaintext" not in sentence
    assert "Strict-Transport-Security" in sentence


# ---------------------------------------------------------------------------
# Fixes from the whole-branch review, 2026-12-15
# ---------------------------------------------------------------------------


def test_an_empty_frame_ancestors_restricts_framing_without_xfo():
    # Both engines read an empty source list as 'none': nothing may frame it.
    assert framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors"}) == []


@pytest.mark.parametrize("order", [0, 1])
def test_invalid_nonce_hashes_merge_across_policies_whatever_the_order(order):
    policies = [CLEAN_CSP + "; script-src 'sha256-abcde'", CLEAN_CSP + "; script-src 'nonce-'"]
    if order:
        policies.reverse()
    (finding,) = [f for f in csp._analyze_csp_all(policies) if f.code == "csp-invalid-nonce-hash"]
    assert finding.level == "error"
    assert finding.data == {
        "sources": [{"source": "'nonce-'", "fault": "empty"}, {"source": "'sha256-abcde'", "fault": "length"}]
    }


# Engine names, in the spellings a sentence would use. Deliberately broad:
# a false positive here costs one word in a comment, a miss costs a sentence
# that goes stale the day an engine changes its mind.
ENGINE_NAMES = ("Chrome", "Chromium", "Blink", "Firefox", "Gecko", "Safari", "WebKit", "Edge")


def test_no_report_sentence_names_a_browser():
    """The human's rule, 2026-12-15: a sentence says "some browsers" or "not
    all browsers", never which. Engine specifics change and the report cannot
    be re-issued when they do; they live in comments and CLAUDE.md instead."""
    offenders = []
    for code, template in headers.MESSAGES.items():
        if any(name in template for name in ENGINE_NAMES):
            offenders.append((code, template))
    for slug, consequence in headers.CONSEQUENCES.items():
        for text in (consequence.name, consequence.text):
            if any(name in text for name in ENGINE_NAMES):
                offenders.append((slug, text))
    for line in _rendered().splitlines():
        # code, header, sentence -- the header column is allowed to be
        # X-WebKit-CSP; only the sentence is the report's own prose.
        sentence = line.split("\t", 2)[2]
        if any(name in sentence for name in ENGINE_NAMES):
            offenders.append(line)
    assert offenders == []


# ---------------------------------------------------------------------------
# The deferred minors, fixed 2026-12-15
# ---------------------------------------------------------------------------


def test_a_plain_scheme_claim_carries_entries_from_every_policy_it_survives_in():
    # Each policy is silent about the other's directive, so both claims survive;
    # the second policy's entry used to vanish because only the first's data
    # was kept.
    findings = csp._analyze_csp_all(["object-src https:", "script-src data:"])
    (finding,) = [f for f in findings if f.code == "csp-plain-scheme"]
    assert finding.data["schemes"] == [
        {"directive": "object-src", "scheme": "https:", "source": "https:"},
        {"directive": "script-src", "scheme": "data:", "source": "data:"},
    ]


def test_a_frame_ancestors_wildcard_names_every_policy_s_sources():
    policies = ["default-src 'self'; frame-ancestors *", "default-src 'self'; frame-ancestors https://*"]
    (finding,) = [f for f in csp._analyze_csp_all(policies) if f.code == "csp-frame-ancestors-wildcard"]
    assert finding.data == {"sources": ["*", "https://*"]}


@pytest.mark.parametrize("order", [0, 1])
def test_a_syntax_finding_names_what_every_policy_got_wrong(order):
    policies = [CLEAN_CSP + "; img-src http://a.example", CLEAN_CSP + "; img-src http://b.example"]
    if order:
        policies.reverse()
    (finding,) = [f for f in csp._analyze_csp_all(policies) if f.code == "csp-http-source"]
    assert finding.data == {"sources": ["http://a.example", "http://b.example"]}


@pytest.mark.parametrize("cookie", ["sid=x; Domain=", "sid=x; Domain= "])
def test_an_empty_domain_is_a_host_only_cookie(cookie):
    # rfc6265bis: an empty domain-attribute makes the cookie host-only.
    # Chromium's GetCookieDomainWithString() makes an empty one a host cookie.
    (finding,) = _no_secure({"Set-Cookie": [cookie], "Strict-Transport-Security": HSTS})
    assert _is_mitigated(finding)


def test_a_dot_only_domain_is_refused_not_host_only():
    # Firefox's CookieParser keeps a lone dot ("not if it's otherwise an empty
    # host") and Chromium canonicalises it to no registrable domain: both
    # refuse the cookie, so it earns the mismatch and nothing about Secure.
    present = {"Set-Cookie": ["sid=x; Domain=."], "Strict-Transport-Security": HSTS}
    assert _no_secure(present) == []
    codes = [f.code for f in headers.analyze(_ex(present, url="https://example.com/"))]
    assert "cookie-domain-mismatch" in codes


@pytest.mark.parametrize("cookie", ["__Secure-sid=x", "__Host-sid=x; Path=/", "__secure-sid=x", "__Secure-sid=x; Secrue"])
@pytest.mark.parametrize("hsts_value", [None, HSTS])
def test_a_prefixed_cookie_without_secure_is_reported_once_as_a_prefix_violation(cookie, hsts_value):
    # The browser refuses the cookie outright, so neither "will send it over
    # plaintext" nor "only HSTS keeps it off plaintext" describes anything:
    # cookie-prefix-violated is the one fact, and it names Secure as unmet.
    # A misspelt Secure is still named, by cookie-unknown-attribute.
    present = {"Set-Cookie": [cookie]}
    if hsts_value:
        present["Strict-Transport-Security"] = hsts_value
    assert _no_secure(present) == []
    findings = headers.analyze(_ex(present, url="https://example.com/"))
    (violated,) = [f for f in findings if f.code == "cookie-prefix-violated"]
    assert "secure" in violated.data["unmet"]


# ---------------------------------------------------------------------------
# Principle 8 applied to the other suppressions, 2026-12-15
# ---------------------------------------------------------------------------


def test_noopener_allow_popups_is_reported_as_partial_support():
    (finding,) = response._analyze_header("Cross-Origin-Opener-Policy", "noopener-allow-popups")
    assert finding.code == "coop-partial-support"
    assert headers.level_of(finding) == "note"
    assert finding.data == {"value": "noopener-allow-popups"}
    assert "not every browser" in headers.describe(finding)


def test_noopener_allow_popups_still_does_not_seek_isolation():
    assert not isolation._seeks_isolation({"cross-origin-opener-policy": ["noopener-allow-popups"]})


def test_a_data_scheme_wildcard_is_a_plain_scheme_claim_on_the_scheme():
    (finding,) = csp._analyze_csp(CLEAN_CSP + "; script-src data://*")
    assert finding.data["schemes"] == [{"directive": "script-src", "scheme": "data:", "source": "data://*"}]


def test_a_data_scheme_wildcard_is_not_a_framing_wildcard():
    # a data: document cannot be a top-level ancestor, so this restricts framing
    # the same as any named host would
    assert csp._wildcard_host("data://*") is None
    assert framing_codes({"content-security-policy": SAFE_CSP + "; frame-ancestors data://*"}) == []


@pytest.mark.parametrize(
    "source,scheme",
    [
        ("data://*", "data:"),
        ("DATA://*/", "data:"),
        ("data://*:*", "data:"),  # a port wildcard matches any port, none included
        ("data://*:443", None),  # no default port for data: in Chromium's SourceAllowPort, so nothing matches
        ("https://*:8443", "https:"),  # http-family keeps a numeric port: every host on that port
        ("https://*", "https:"),
        ("chrome-extension://*", None),
        ("*", None),
        ("'self'", None),
    ],
)
def test_which_star_hosts_are_scheme_wildcards(source, scheme):
    assert csp._scheme_wildcard(source) == scheme



# ---------------------------------------------------------------------------
# Second review, Important 2: a Permissions-Policy header the browser drops
# ---------------------------------------------------------------------------
# Blink parses the header with net::structured_headers::ParseDictionary and
# returns {} on any error (permissions_policy_parser.cc, ParsePermissionsPolicyToIR),
# so "is this a structured field dictionary" is the one question that decides
# whether the header exists at all -- for pp-invalid, for narrowing fp-wildcard
# and for fp-conflicts alike.


@pytest.mark.parametrize(
    "value",
    [
        "",  # an empty dictionary is a dictionary
        "geolocation=()",
        'geolocation=(self "https://a.example")',
        "camera=*",
        "fullscreen=self",
        "a=(), b=()",
        "a=() , b=()",  # OWS around the comma
        "usb=(); report-to=x",  # a parameter on the inner list
        "geolocation=(), bogus",  # a Boolean member
        "geolocation=(self), camera",
        'a=1, b=-1.5, c=?1, d=:AAE=:, e="str\\\\ing \\"q\\""',  # every bare item type
    ],
)
def test_structured_field_dictionaries_that_parse(value):
    assert policies._is_sf_dictionary(value)


@pytest.mark.parametrize(
    "value",
    [
        "geolocation=('self')",  # ' is not a bare item start
        "geolocation=(); camera=()",  # `()` is not a parameter value
        "payment='self'",
        "geolocation 'self'; vibrate 'none'",  # the Feature-Policy spelling
        "Geolocation=()",  # keys are lower-case
        "geolocation=(self,)",
        "geolocation=(self",
        "camera=",
        "=()",
        "a=(), ",  # trailing comma
        "a=() b=()",  # missing comma
        '"unterminated',
        "a=(self) x",
        "a=1234567890123456",  # 16 digits
        "a=1.2345",  # 4 fractional digits
        "a=:not base64!:",
        "a=?2",
        'a="caf\u00e9"',  # a string is ASCII 0x20-0x7E
    ],
)
def test_structured_field_dictionaries_that_do_not_parse(value):
    assert not policies._is_sf_dictionary(value)


@pytest.mark.parametrize(
    "value,code",
    [
        ("geolocation=('self')", "pp-legacy-syntax"),
        ("geolocation=(); camera=()", "pp-legacy-syntax"),
        ("geolocation=(self,)", "pp-invalid"),
        ("camera=", "pp-invalid"),
    ],
)
def test_a_header_blink_drops_is_reported_as_dropped(value, code):
    assert [f.code for f in policies._analyze_pp(value)] == [code]


def test_a_boolean_member_is_a_valid_header_not_a_dropped_one():
    # was pp-invalid: "browsers ignore the whole header", which Blink does not
    assert policies._analyze_pp("geolocation=(), bogus") == []


@pytest.mark.parametrize(
    "pp,features",
    [
        ("geolocation=('self')", ["camera", "geolocation"]),  # dropped: nothing overrides either wildcard
        ("geolocation=(); camera=()", ["camera", "geolocation"]),  # dropped: both wildcards live
        ("geolocation=()", ["camera"]),  # kept: geolocation overridden, camera appended
    ],
)
def test_fp_wildcard_is_narrowed_only_by_a_header_the_browser_keeps(pp, features):
    present = {"feature-policy": "geolocation *; camera *", "permissions-policy": pp}
    (finding,) = [f for f in headers.analyze(_ex(present)) if f.code == "fp-wildcard"]
    assert finding.data == {"features": features}


def test_a_dropped_permissions_policy_conflicts_with_nothing():
    # one source of truth once the browser has dropped the other
    present = {"feature-policy": "geolocation *", "permissions-policy": "geolocation=('self')"}
    codes = [f.code for f in headers.analyze(_ex(present))]
    assert "fp-conflicts" not in codes
    assert "pp-legacy-syntax" in codes



# ---------------------------------------------------------------------------
# Second review, the deferred minors, fixed by request
# ---------------------------------------------------------------------------


def test_a_refused_namesake_does_not_block_mitigation_of_the_stored_cookie():
    # `sid=x; Domain=evil.example` is refused (domain mismatch) and exists in
    # no browser; the only `sid` a browser holds is host-only, and HSTS covers
    # that one. The refused cookie used to be counted and keep the warning.
    present = {"Set-Cookie": ["sid=x; Domain=evil.example", "sid=y"], "Strict-Transport-Security": HSTS}
    (finding,) = _no_secure(present)
    assert _is_mitigated(finding)


@pytest.mark.parametrize("url", ["https://", "HTTPS://", "//", "https:///", "wss://"])
def test_an_endpoint_url_with_no_host_is_delivered_to_nowhere(url):
    # GURL and NS_NewURI both reject an empty host for a special scheme, so no
    # group is defined by it in either engine
    assert response._delivery(url) == "nowhere"
    assert response._delivery(url, relative_resolves=False) == "nowhere"


@pytest.mark.parametrize("url", ["https:example.test/r", "https:///example.test/r"])
def test_a_special_scheme_tolerates_missing_or_extra_slashes(url):
    # the URL standard's special-authority-ignore-slashes state: both parse to
    # https://example.test/r in both engines
    assert response._delivery(url) == "everywhere"


def test_repeated_permissions_policy_headers_are_read_joined():
    # Chromium's GetResponseHeader joins repeated headers with ", " before the
    # dictionary parse, so two headers override what one of them would not
    present = {"feature-policy": "geolocation *; camera *", "permissions-policy": ["geolocation=()", "camera=()"]}
    assert not [f for f in headers.analyze(_ex(present)) if f.code == "fp-wildcard"]


def test_a_repeated_permissions_policy_with_one_bad_value_is_dropped_whole():
    present = {"feature-policy": "geolocation *; camera *", "permissions-policy": ["geolocation=()", "camera=('self')"]}
    (finding,) = [f for f in headers.analyze(_ex(present)) if f.code == "fp-wildcard"]
    assert finding.data == {"features": ["camera", "geolocation"]}


def test_merging_findings_without_data_keeps_data_absent():
    # csp-unsafe-eval carries no data; two policies raising it must not turn
    # None into {}, or identity() changes for a reason nobody asked for
    policies = [CLEAN_CSP + "; script-src 'self' 'unsafe-eval'"] * 2
    (finding,) = [f for f in csp._analyze_csp_all(policies) if f.code == "csp-unsafe-eval"]
    assert finding.data is None


def test_coop_sentences_name_the_opener_not_isolation():
    # noopener-allow-popups never provided cross-origin isolation (only
    # same-origin does); what a non-recognising browser loses is the severed
    # opener. coop-unsafe-none had the same looseness.
    for code in ("coop-partial-support", "coop-unsafe-none"):
        assert "keeps a reference to its window" in headers.MESSAGES[code]
        assert "isolation" not in headers.MESSAGES[code]
