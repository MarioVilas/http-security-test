#!/usr/bin/python3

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

"""Content-Security-Policy.

The largest analysis here by some way, and self-contained: a policy is parsed
and judged on its own terms, and the only thing it needs from elsewhere is
somewhere to put a finding.
"""

from .findings import SEVERITIES, Finding

# Fetch directives fall back to default-src when they are absent.
# https://www.w3.org/TR/CSP3/#directives-fetch
FETCH_DIRECTIVES = frozenset(
    [
        "child-src",
        "connect-src",
        "default-src",
        "font-src",
        "frame-src",
        "img-src",
        "manifest-src",
        "media-src",
        "object-src",
        "prefetch-src",
        "script-src",
        "script-src-attr",
        "script-src-elem",
        "style-src",
        "style-src-attr",
        "style-src-elem",
        "worker-src",
    ]
)


def split_policies(value):
    """The policies in one Content-Security-Policy header value.

    CSP3 defines that value as a `serialized-policy-list` -- `1#serialized-policy`
    -- so one header line may carry several policies separated by commas, and a
    response sending two policies that way is indistinguishable from one sending
    them in two header lines. The unit of analysis is therefore the policy and
    never the line, which is what `parse_csp` must be handed.

    Both engines split before parsing, and both say so. Chromium's
    `ParseContentSecurityPolicies()` walks `SplitAndTrim(header_value, ",")`
    (`services/network/public/cpp/content_security_policy/`
    `content_security_policy.cc`), on top of `HttpResponseHeaders::AddHeader()`
    already splitting coalescing headers; Firefox's `CSP_AppendCSPFromHeader()`
    (`dom/security/nsCSPUtils.cpp`) tokenizes on ',' because "multiple headers
    could be concatenated into one comma-separated list of policies".

    Empty elements are dropped. RFC 9110 5.6.1.2 requires a recipient to "parse
    and ignore a reasonable number of empty list elements", and a policy with no
    directives constrains nothing in any case.

    Deliberately NOT quote-aware, because neither engine is at this layer. A
    comma inside a report-uri splits the policy in a real browser too, so
    reading it as a separator agrees with them rather than approximating them.
    """
    return [policy for policy in (chunk.strip() for chunk in value.split(",")) if policy]


def parse_csp(value):
    """Parse a CSP header into an ordered {directive: [source, ...]} mapping.

    Takes ONE policy, not a header value: a value may carry several, and
    `split_policies()` is what separates them. Passing a whole value here reads
    the next policy's directive name as a source of the previous one.

    Directive names are lowercased. Source expressions keep their case, because
    host sources are case-sensitive in their path component. Repeated
    directives are ignored after the first, which is what the spec requires of
    user agents.
    """
    directives = {}
    for chunk in value.split(";"):
        parts = chunk.split()
        if not parts:
            continue
        name = parts[0].lower()
        if name in directives:
            continue
        directives[name] = parts[1:]
    return directives


def _sources(directives, name):
    """Effective sources for a fetch directive, honouring the default-src fallback.

    Returns None when the directive is neither set nor inherited.
    """
    if name in directives:
        return directives[name]
    if name in FETCH_DIRECTIVES and "default-src" in directives:
        return directives["default-src"]
    return None


def _has_keyword(sources, keyword):
    return sources is not None and any(s.lower() == keyword for s in sources)


# Quoted source expressions that make a browser ignore 'unsafe-inline' in the
# same source list.
# https://www.w3.org/TR/CSP3/#allow-all-inline
NONCE_HASH_PREFIXES = ("nonce-", "sha256-", "sha384-", "sha512-")


# The CSP3 grammar for what follows the prefix: `base64-value = 1*( ALPHA /
# DIGIT / "+" / "/" / "-" / "_" )*2( "=" )`. Both alphabets at once, because a
# nonce may be either.
_BASE64_VALUE_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_")


# Faults no parser gets past -- csp-invalid-nonce-hash escalates to error on
# these. The rest are readable but not the grammar, and some engine drops them.
NONCE_HASH_UNREADABLE = frozenset(["empty", "character", "unterminated"])


def _is_nonce_hash(source):
    """Whether a source is written as a quoted nonce or hash, well-formed or not.

    The opening quote is required: unquoted, `nonce-abc` is a host source, and
    csp-invalid-keyword already says so.
    """
    return source[:1] == "'" and source[1:].lower().startswith(NONCE_HASH_PREFIXES)


def _nonce_hash_fault(source):
    """Why a browser would drop this nonce or hash, or None if none would.

    None too for a source that is not a quoted nonce or hash at all. All three
    engines decide 'unsafe-inline' from the source list they PARSED, after
    dropping what failed -- Chromium AllowAllInline() (csp_source_list.cc),
    Firefox allowsAllInlineBehavior() (nsCSPUtils.cpp), WebKit allowInline()
    (ContentSecurityPolicySourceList.h) -- and one engine dropping it is
    enough to leave 'unsafe-inline' live for that engine's users. The rule is
    the CSP3 grammar, plus real base64 for a hash, so no table of engines
    lives here:

    - "unterminated": no closing quote.
    - "empty": nothing after the prefix, or only padding.
    - "character": outside both base64 alphabets and "=".
    - "padding": "=" before the end, or more than two of them.
    - "length" (hash only): a length no base64 encoder emits, 1 mod 4 once the
      padding is gone. Chromium and WebKit drop it.
    - "alphabet" (hash only): `+/` mixed with `-_`, which only WebKit drops.

    A wrong-length but decodable digest is NOT a fault: no engine checks a
    hash's length against its algorithm.
    """
    if not _is_nonce_hash(source):
        return None
    body = source[1:]
    if not body.endswith("'"):
        return "unterminated"
    body = body[:-1]
    prefix = body[: body.index("-") + 1].lower()
    value = body[len(prefix) :]
    stripped = value.rstrip("=")
    if not stripped:
        return "empty"
    if set(value) - _BASE64_VALUE_CHARS - {"="}:
        return "character"
    if "=" in stripped or len(value) - len(stripped) > 2:
        return "padding"
    if prefix != "nonce-":
        if len(stripped) % 4 == 1:
            return "length"
        if set(stripped) & set("+/") and set(stripped) & set("-_"):
            return "alphabet"
    return None


def _ignores_unsafe_inline(sources, script=False):
    """Whether something in this source list makes 'unsafe-inline' inert.

    A nonce-source or a hash-source does, in that same list, which is why
    serving both is the documented way to keep older browsers working while
    modern ones enforce the nonce. Only a quoted expression counts: unquoted,
    `nonce-abc` is a host source and silences nothing. And only one a browser
    keeps: see `_nonce_hash_fault()` -- a dropped source excuses nothing.

    'strict-dynamic' does too, but only for script: it is defined to make the
    allowlist and 'unsafe-inline' be ignored, and it has no meaning in a style
    list.
    """
    if sources is None:
        return False
    for source in sources:
        if source[:1] != "'":
            continue
        keyword = source[1:].lower()
        if keyword.startswith(NONCE_HASH_PREFIXES):
            if _nonce_hash_fault(source) is None:
                return True
            continue
        if script and keyword.startswith("strict-dynamic"):
            return True
    return False


# The list a browser consults is not always the directive you asked about: -elem
# and -attr fall back to their base directive, which falls back to default-src.
# Inline <script> and inline event handlers are governed by different ones, and
# either is an injection surface.
# https://www.w3.org/TR/CSP3/#directive-fallback-list
CSP_FALLBACKS = {
    "script-src": ("script-src", "default-src"),
    "script-src-elem": ("script-src-elem", "script-src", "default-src"),
    "script-src-attr": ("script-src-attr", "script-src", "default-src"),
    "style-src-elem": ("style-src-elem", "style-src", "default-src"),
    "style-src-attr": ("style-src-attr", "style-src", "default-src"),
    "object-src": ("object-src", "default-src"),
    # base-uri is not a fetch directive and inherits from nothing
    "base-uri": ("base-uri",),
}


# Every directive the standard defines. A name outside this set is one browsers
# ignore; a name *inside* it appearing as a source value is a missing semicolon.
CSP_DIRECTIVES = frozenset(
    [
        "base-uri",
        "block-all-mixed-content",
        "child-src",
        "connect-src",
        "default-src",
        "disown-opener",
        "font-src",
        "form-action",
        "frame-ancestors",
        "frame-src",
        "img-src",
        "manifest-src",
        "media-src",
        "navigate-to",
        "object-src",
        "plugin-types",
        "prefetch-src",
        "reflected-xss",
        "referrer",
        "report-to",
        "report-uri",
        "require-sri-for",
        "require-trusted-types-for",
        "sandbox",
        "script-src",
        "script-src-attr",
        "script-src-elem",
        "style-src",
        "style-src-attr",
        "style-src-elem",
        "trusted-types",
        "upgrade-insecure-requests",
        "webrtc",
        "worker-src",
    ]
)


# Directives whose values are source expressions. The rest -- sandbox,
# reflected-xss, trusted-types, report-to -- take bare tokens of their own, so
# keyword syntax does not apply to them.
CSP_SOURCE_DIRECTIVES = FETCH_DIRECTIVES | frozenset(["base-uri", "form-action", "frame-ancestors", "navigate-to"])


# Directives dropped from the standard: browsers parse them and do nothing.
CSP_DEPRECATED_DIRECTIVES = frozenset(["disown-opener", "plugin-types", "reflected-xss", "referrer"])


# Where a source expression decides whether injected script gets to run.
CSP_XSS_DIRECTIVES = (
    "script-src",
    "script-src-attr",
    "script-src-elem",
    "object-src",
    "base-uri",
)


# A bare scheme in one of those lists lets every host reachable over it supply
# script, which is barely narrower than no policy at all.
CSP_XSS_SCHEMES = frozenset(["data:", "http:", "https:"])


# Quoted source expressions the standard defines.
CSP_KEYWORDS = frozenset(
    [
        "'allow-duplicates'",
        "'block'",
        "'inline-speculation-rules'",
        "'none'",
        "'report-sample'",
        "'script'",
        "'self'",
        "'strict-dynamic'",
        "'unsafe-eval'",
        "'unsafe-hashed-attributes'",
        "'unsafe-hashes'",
        "'unsafe-inline'",
        "'wasm-eval'",
        "'wasm-unsafe-eval'",
    ]
)


CSP_KEYWORDS_UNQUOTED = frozenset(k.strip("'") for k in CSP_KEYWORDS)


# A nonce is per-response secret: too short or outside base64 and it is
# guessable, which hands an injected script the one token the policy trusts.
CSP_MIN_NONCE_LENGTH = 8


CSP_NONCE_CHARSET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-=")


def _csp_host(source):
    """The host part of a source expression, without scheme, port or path."""
    host = source.rsplit("//", 1)[-1].split("/")[0]
    if host.startswith("["):  # bracketed IPv6 literal
        return host[: host.find("]") + 1]
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


# Where a wildcard host is a defect: every fetch directive, and base-uri, where
# `*` admits every base URL an injected <base> can reach (Chromium
# CSPSourceListAllows, Firefox nsCSPHostSrc::permits).
CSP_WILDCARD_DIRECTIVES = FETCH_DIRECTIVES | frozenset(["base-uri"])


# The schemes a wildcard host may carry and still mean "every host on the web".
# Not any scheme: `chrome-extension://*` is a correct configuration (vercel.com,
# nextjs.org). `data://*` is not a host wildcard either -- a data: URL has no
# host, so it admits no origin anyone frames from -- but it IS a scheme
# wildcard for the XSS directives, see `_scheme_wildcard()`.
CSP_WILDCARD_SCHEMES = frozenset(["http", "https"])


def _wildcard_host(source):
    """What a source whose host-part is exactly `*` admits, or None.

    "*" for every host whatever the scheme -- `*`, `*:443`, `*:*` -- and the
    scheme for every host on that scheme -- `https://*`, `http://*:*`. Both
    engines read a `*` host as a wildcard with or without a scheme (Chromium
    is_host_wildcard in csp_source.cc, Firefox nsCSPHostSrc::permits), and the
    port may be `*` too. None for anything else: a keyword, a host with a
    label, a scheme outside CSP_WILDCARD_SCHEMES, and any path but `/`, because
    a path is a real restriction (`https://*/static/` is not every URL) while
    `/` prefix-matches every path and restricts nothing. An empty port (`*:`)
    is None too: both engines drop that source (Chromium ParsePort, Firefox
    nsCSPParser::port), so it allows nothing.
    """
    parts = _star_host_scheme(source)
    if parts is None:
        return None
    scheme, _ = parts
    if scheme == "":
        return "*"
    return scheme if scheme in CSP_WILDCARD_SCHEMES else None


def _star_host_scheme(source):
    """`(scheme, port)` of a source whose host-part is exactly `*`, or None.

    `scheme` is "" when the source has none; `port` is "" when absent, "*",
    or the digits written. The parse behind `_wildcard_host()` and
    `_scheme_wildcard()`, which read the result differently: one asks what
    hosts it admits, the other what scheme.
    """
    if source[:1] == "'":
        return None
    lowered = source.lower()
    scheme, separator, rest = lowered.partition("://")
    if not separator:
        scheme, rest = "", lowered
    if rest.endswith("/") and rest.count("/") == 1:
        rest = rest[:-1]  # a path of `/` alone
    # Any other path needs no check of its own: it leaves the host-part
    # `*/static/` or the port `443/x`, and neither passes the test below.
    host, colon, port = rest.partition(":")
    if host != "*" or not (not colon or port == "*" or (port.isascii() and port.isdigit())):
        return None
    return scheme, port


def _scheme_wildcard(source):
    """The scheme `<scheme>://*` admits every URL of, with its colon, or None.

    `https://*` is `https:` in other words, and so is `data://*` for `data:`
    -- in Chromium. A data: URL has no host, and both the network service
    (csp_source.cc SourceAllowHost) and Blink (csp_source.cc HostMatches)
    pass an empty host for a non-standard URL, which a `*` host-part with no
    host of its own matches unconditionally; so `script-src data://*` runs
    any data: script there. Firefox refuses a `*` host for data, blob and
    filesystem URLs and matches nothing. One engine open is enough
    (principle 8), and "matches nothing in Firefox" was the one-engine
    suppression this replaced. Only the XSS schemes count: `chrome-extension`
    URLs are not attacker-supplied.
    """
    parts = _star_host_scheme(source)
    if parts is None or not parts[0]:
        return None
    scheme, port = parts
    if scheme + ":" not in CSP_XSS_SCHEMES:
        return None
    if scheme not in CSP_WILDCARD_SCHEMES and port not in ("", "*"):
        # A numeric port on a scheme with no default port matches nothing:
        # Chromium's SourceAllowPort compares it against DefaultPortForScheme,
        # which is unspecified for data:, and a data: URL carries no port of
        # its own. `*` as the port matches any port, none included.
        return None
    return scheme + ":"


def _looks_like_ip(host):
    if host.startswith("[") or host.count(":") > 1:
        return True
    octets = host.split(".")
    return len(octets) == 4 and all(o.isdigit() for o in octets)


def _analyze_syntax(directives):
    """Findings about a policy that does not say what it appears to say.

    These are the defects that survive review precisely because the header looks
    right: a browser reads it, discards the broken part, and enforces the rest
    without complaint.
    """
    findings = []

    # A directive name sitting in a value list means a semicolon was forgotten,
    # which silently demotes that directive to a hostname nobody will ever serve.
    stray = sorted(
        {source.lower() for sources in directives.values() for source in sources if source.lower() in CSP_DIRECTIVES}
    )
    if stray:
        findings.append(
            Finding(
                "Content-Security-Policy",
                "csp-missing-semicolon",
                {"directives": stray},
            )
        )

    unknown = sorted(name for name in directives if name not in CSP_DIRECTIVES)
    if unknown:
        findings.append(
            Finding(
                "Content-Security-Policy",
                "csp-unknown-directive",
                {"directives": unknown},
            )
        )

    obsolete = sorted(name for name in directives if name in CSP_DEPRECATED_DIRECTIVES)
    if obsolete:
        findings.append(
            Finding(
                "Content-Security-Policy",
                "csp-deprecated-directive",
                {"directives": obsolete},
            )
        )

    # Only source lists take source expressions. sandbox, reflected-xss and the
    # Trusted Types directives take bare tokens of their own, where an unquoted
    # `block` or `allow` is exactly right.
    invalid = sorted(
        {
            source
            for name, sources in directives.items()
            if name in CSP_SOURCE_DIRECTIVES
            for source in sources
            if _is_invalid_keyword(source)
        }
    )
    if invalid:
        findings.append(Finding("Content-Security-Policy", "csp-invalid-keyword", {"sources": invalid}))

    # Absent rather than weak: a browser drops these, so they are reported for
    # what they are, and never as a guessable nonce as well.
    faults = {source: _nonce_hash_fault(source) for sources in directives.values() for source in sources}
    dropped = sorted((source, fault) for source, fault in faults.items() if fault)
    if dropped:
        unreadable = any(fault in NONCE_HASH_UNREADABLE for _, fault in dropped)
        findings.append(
            Finding(
                "Content-Security-Policy",
                "csp-invalid-nonce-hash",
                {"sources": [{"source": source, "fault": fault} for source, fault in dropped]},
                "error" if unreadable else "warning",
            )
        )

    weak = sorted({source for sources in directives.values() for source in sources if _is_weak_nonce(source)})
    if weak:
        findings.append(
            Finding(
                "Content-Security-Policy",
                "csp-nonce-weak",
                {"nonces": weak, "minimum": CSP_MIN_NONCE_LENGTH},
            )
        )

    return findings


def _is_invalid_keyword(source):
    """Whether a source expression is a keyword a browser will not read as one."""
    lowered = source.lower()
    if lowered in CSP_KEYWORDS_UNQUOTED or lowered.startswith(NONCE_HASH_PREFIXES):
        return True  # the quotes were forgotten
    if source[:1] != "'":
        return False
    return not (lowered in CSP_KEYWORDS or lowered[1:].startswith(NONCE_HASH_PREFIXES))


def _is_weak_nonce(source):
    if _nonce_hash_fault(source) is not None:
        return False  # dropped, not weak: csp-invalid-nonce-hash has it
    lowered = source.lower()
    if not (lowered.startswith("'nonce-") and lowered.endswith("'")):
        return False
    nonce = source[len("'nonce-") : -1]
    return len(nonce) < CSP_MIN_NONCE_LENGTH or not set(nonce) <= CSP_NONCE_CHARSET


def _analyze_csp(value):
    findings = []
    directives = parse_csp(value)

    # Inline scripts and inline styles are separate defects with separate
    # consequences, so they are separate findings: a policy that nonces its
    # scripts and allows inline CSS still stops script injection cold.
    def _inline_offenders(surfaces, script):
        """The directives that leave these inline surfaces unrestricted.

        Names the directive a browser actually consults, which may not be the
        one the surface is called after.
        """
        offenders = set()
        for surface in surfaces:
            for name in CSP_FALLBACKS[surface]:
                if name not in directives:
                    continue
                sources = directives[name]
                if _has_keyword(sources, "'unsafe-inline'") and not _ignores_unsafe_inline(sources, script):
                    offenders.add(name)
                break
        return sorted(offenders)

    inline_script = _inline_offenders(("script-src-elem", "script-src-attr"), script=True)
    if inline_script:
        findings.append(
            Finding(
                "Content-Security-Policy",
                "csp-unsafe-inline",
                {"directives": inline_script},
            )
        )

    inline_style = _inline_offenders(("style-src-elem", "style-src-attr"), script=False)
    if inline_style:
        findings.append(
            Finding(
                "Content-Security-Policy",
                "csp-unsafe-inline-style",
                {"directives": inline_style},
            )
        )

    if _has_keyword(_sources(directives, "script-src"), "'unsafe-eval'"):
        findings.append(Finding("Content-Security-Policy", "csp-unsafe-eval"))

    if "default-src" not in directives and "script-src" not in directives:
        findings.append(Finding("Content-Security-Policy", "csp-no-default-src"))

    wildcarded = sorted(
        name
        for name, sources in directives.items()
        if name in CSP_WILDCARD_DIRECTIVES and any(_wildcard_host(s) == "*" for s in sources)
    )
    if wildcarded:
        findings.append(Finding("Content-Security-Policy", "csp-wildcard", {"directives": wildcarded}))

    frame_ancestors = directives.get("frame-ancestors")
    if frame_ancestors is None:
        findings.append(Finding("Content-Security-Policy", "csp-no-frame-ancestors"))
    else:
        # `https://*` admits every https origin, which is every origin that
        # matters for framing; an empty directive admits none.
        wild = [source for source in frame_ancestors if _wildcard_host(source)]
        if wild:
            findings.append(Finding("Content-Security-Policy", "csp-frame-ancestors-wildcard", {"sources": wild}))

    if "object-src" not in directives and "default-src" not in directives:
        findings.append(Finding("Content-Security-Policy", "csp-no-object-src"))

    if "base-uri" not in directives:
        findings.append(Finding("Content-Security-Policy", "csp-no-base-uri"))

    # A bare scheme where script comes from is barely narrower than no policy:
    # every host reachable over it qualifies, and `https://*` says the same in
    # other words -- one claim, so a policy writing it one way and a sibling
    # writing it the other agree rather than miss each other in the combiner.
    schemed = set()
    for name in CSP_XSS_DIRECTIVES:
        for candidate in CSP_FALLBACKS[name]:
            if candidate not in directives:
                continue
            sources = directives[candidate]
            # 'strict-dynamic' makes the allowlist inert, and pairing it with a
            # scheme is the documented fallback for browsers that lack it. A
            # nonce or a hash does not: it switches off 'unsafe-inline', never
            # the allowlist (Chromium CheckSource(), Firefox
            # nsCSPDirective::permits), so `'nonce-x' https:` runs any https
            # script -- and a data: one, per WPT source-file-data-scheme.html.
            if not (name.startswith("script-") and _has_keyword(sources, "'strict-dynamic'")):
                for source in sources:
                    lowered = source.lower()
                    if lowered in CSP_XSS_SCHEMES:
                        schemed.add((candidate, lowered, source))
                    elif _scheme_wildcard(source):
                        schemed.add((candidate, _scheme_wildcard(source), source))
            break
    if schemed:
        findings.append(
            Finding(
                "Content-Security-Policy",
                "csp-plain-scheme",
                {
                    "schemes": [
                        {"directive": name, "scheme": scheme, "source": source}
                        for name, scheme, source in sorted(schemed)
                    ]
                },
            )
        )

    insecure = sorted(
        {source for sources in directives.values() for source in sources if source.lower().startswith("http://")}
    )
    if insecure:
        findings.append(Finding("Content-Security-Policy", "csp-http-source", {"sources": insecure}))

    addresses = sorted(
        {
            _csp_host(source)
            for sources in directives.values()
            for source in sources
            if source[:1] != "'" and _looks_like_ip(_csp_host(source))
        }
    )
    if addresses:
        findings.append(Finding("Content-Security-Policy", "csp-ip-source", {"addresses": addresses}))

    findings.extend(_analyze_syntax(directives))

    return findings


# A syntax defect belongs to the text of one policy, so any occurrence counts.
# Everything else describes what a policy permits, and a browser enforces every
# policy a response carries -- a resource must satisfy all of them -- so the
# effective policy is their intersection and a weakness has to be in every one.
CSP_SYNTAX_CODES = frozenset(
    [
        "csp-deprecated-directive",
        "csp-http-source",
        "csp-invalid-nonce-hash",
        "csp-invalid-keyword",
        "csp-ip-source",
        "csp-missing-semicolon",
        "csp-nonce-weak",
        "csp-unknown-directive",
    ]
)


# Which directive a claim is about, for the combinable codes whose finding does
# not name one in its `data`. NOT a table of default values: CSP has none, and
# an absent directive with no default-src to fall back on restricts nothing at
# all. This says which directive decides whether a policy speaks to the claim,
# which is what `_sources()` is then asked about.
CSP_CODE_DIRECTIVE = {
    "csp-frame-ancestors-wildcard": "frame-ancestors",
    "csp-no-base-uri": "base-uri",
    # about script loading, which is what the message says: "sets neither
    # default-src nor script-src". _sources() applies the fallback.
    "csp-no-default-src": "script-src",
    "csp-no-frame-ancestors": "frame-ancestors",
    "csp-no-object-src": "object-src",
    "csp-unsafe-eval": "script-src",
}


# The codes whose data pairs each offending value with the directive it sits
# in, under a key of their own. `directives` is the common spelling and needs
# no entry; csp-plain-scheme is the one code carrying {directive, scheme} pairs
# instead, because its sentence names the scheme and the directive together.
# Declared rather than sniffed out of the data's shape, for the same reason
# CODE_HEADER is declared: a structural guess is a lookup that rots quietly.
CSP_CLAIM_PAIRS = {"csp-plain-scheme": "schemes"}


def _claim_directives(finding):
    """The directives one finding claims something about.

    KeyError for a combinable code that names no directive, deliberately and
    for the same reason `describe()` raises on a missing template: a claim the
    combiner cannot locate is a bug in the tables, not a finding to guess at.
    """
    data = finding.data or {}
    named = data.get("directives")
    if named:
        return list(named)
    key = CSP_CLAIM_PAIRS.get(finding.code)
    if key:
        return [entry["directive"] for entry in data[key]]
    return [CSP_CODE_DIRECTIVE[finding.code]]


def _with_directives(finding, directives):
    """The finding, restricted to the directives whose claims survived.

    A finding that never named directives is returned untouched -- adding the
    key would put a field in the schema that the code's message never had.
    """
    data = dict(finding.data or {})
    if data.get("directives"):
        data["directives"] = directives
    elif finding.code in CSP_CLAIM_PAIRS:
        key = CSP_CLAIM_PAIRS[finding.code]
        data[key] = [entry for entry in data[key] if entry["directive"] in directives]
    else:
        return finding
    return finding._replace(data=data)


def _merged(findings):
    """One finding for a code several policies raised: every value, worst level.

    Keeping the first policy's finding drops what its siblings said -- the
    second policy's offending source, the second directive whose claim
    survived -- which is exactly what a reader has to fix before the claim
    goes away. So a list in the data is the union of every policy's, sorted
    as one policy sorts its own; anything else is the same in each.

    The level is the worst any policy earned: an escalated finding's level
    follows its data, so header order must not decide it.
    """
    # Absent stays absent: a code that carries no data (csp-unsafe-eval) must
    # not come out of the merge with {}, or identity() changes for nothing.
    if all(finding.data is None for finding in findings):
        data = None
    else:
        data = {}
        for finding in findings:
            for key, value in (finding.data or {}).items():
                if isinstance(value, list):
                    kept = data.setdefault(key, [])
                    kept.extend(item for item in value if item not in kept)
                else:
                    data.setdefault(key, value)
        for key, value in data.items():
            if isinstance(value, list):
                value.sort(key=lambda item: tuple(item.values()) if isinstance(item, dict) else (item,))
    levels = [finding.level for finding in findings if finding.level is not None]
    level = min(levels, key=SEVERITIES.index) if levels else None
    return findings[0]._replace(data=data, level=level)


def _analyze_csp_all(policies):
    """Findings for every Content-Security-Policy the response carries.

    One policy is the ordinary case and answers for itself. Several are enforced
    together -- a resource must satisfy all of them -- so the question is never
    what a policy says but what survives the intersection.

    **The unit is the claim, `(code, directive)`, not the code.** Two policies
    permissive about different directives agree about nothing, and intersecting
    on the code alone reports the one they share: `script-src *` beside
    `img-src *` becomes "a wildcard is effective" when the sibling policy pins
    both to 'self' and none is.

    **A policy that does not constrain a directive permits it.** That is the
    third state, and the one the older rule collapsed: absence of a finding
    meant "this policy blocks it", when a policy silent about script blocks
    nothing and a browser runs the inline script anyway. `_sources()` returning
    None is exactly that test.

    The coverage codes need no special case under this rule and did not get
    one. For `csp-no-frame-ancestors`, "does not constrain frame-ancestors" IS
    "reports the gap", so the rule collapses to "every policy reports it" --
    which is what a gap has always meant. Syntax defects stay any-policy: the
    text of one policy is broken however its siblings read.
    """
    if len(policies) == 1:
        return _analyze_csp(policies[0])

    parsed = [parse_csp(policy) for policy in policies]
    per_policy = [_analyze_csp(policy) for policy in policies]
    claimed = [
        {
            (finding.code, directive)
            for finding in findings
            if finding.code not in CSP_SYNTAX_CODES
            for directive in _claim_directives(finding)
        }
        for findings in per_policy
    ]

    def survives(code, directive):
        return all(
            (code, directive) in claims or _sources(directives, directive) is None
            for claims, directives in zip(claimed, parsed)
        )

    order, surviving = [], {}
    for findings in per_policy:
        for finding in findings:
            if finding.code not in order:
                order.append(finding.code)
            if finding.code in CSP_SYNTAX_CODES:
                continue
            kept = surviving.setdefault(finding.code, [])
            for directive in _claim_directives(finding):
                if directive not in kept and survives(finding.code, directive):
                    kept.append(directive)

    findings = []
    for code in order:
        merged = _merged([f for fs in per_policy for f in fs if f.code == code])
        if code in CSP_SYNTAX_CODES:
            findings.append(merged)
        elif surviving[code]:
            findings.append(_with_directives(merged, surviving[code]))
    return findings
