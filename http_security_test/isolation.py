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

"""Who may reach into this document, and what it may embed.

COOP, COEP and CORP work as a set: cross-origin isolation needs two of them
agreeing, so each is judged in the light of the others. The CORS family lives
here too -- Access-Control-Allow-Origin and its siblings answer the same
question from the other side, and they read each other the same way: what a
wildcard means depends on whether the response asked for credentials.
"""

from .findings import Finding
from .message import _lookup_all, _sole_value

# COOP values that sever the opener relationship. noopener-allow-popups cuts the
# document's own opener while still letting it open popups that keep theirs,
# which is what a page doing OAuth-style popup flows needs. Only same-origin
# earns crossOriginIsolated -- see _seeks_isolation.
COOP_VALUES = frozenset(["same-origin", "same-origin-allow-popups", "noopener-allow-popups"])

# The valid values not every engine recognises. BCD Cross-Origin-Opener-Policy
# `noopener-allow-popups`: Chrome 131 / Safari 18.4 / Firefox false -- and an
# engine that does not know a value treats the header as unsafe-none, so users
# of that one get no COOP from it. Reported at note (principle 8: a protection
# some users lack is reported, at a lower rating when the gap is narrow) rather
# than passed as valid, which it was until 2026-12-15. Empty the day BCD shows
# every engine; the table, not the rule, is what has a shelf life.
COOP_PARTIAL_VALUES = frozenset(["noopener-allow-popups"])


COEP_VALUES = frozenset(["unsafe-none", "require-corp", "credentialless"])


CORP_VALUES = frozenset(["same-site", "same-origin", "cross-origin"])


# Fetch's forbidden methods, which a browser refuses to send however a response
# answers a preflight. Matched case-insensitively, as both engines do: Chromium
# `IsForbiddenMethod` (services/network/public/cpp/cors/cors.cc:484), whose unit
# test pins `CoNnEcT`, and Firefox `FetchUtil.cpp:38`.
FORBIDDEN_METHODS = frozenset(["connect", "trace", "track"])


# The CORS response headers whose `*` stops being a wildcard as soon as the
# request carries credentials. Fetch's CORS-preflight fetch reaches the
# `contains *` test only after `request's credentials mode is include` has
# already failed, so on the credentialed requests the response asked for, each
# of these grants precisely nothing.
CREDENTIALS_WILDCARD_CODES = (
    ("Access-Control-Allow-Methods", "acam-credentials-wildcard"),
    ("Access-Control-Allow-Headers", "acah-credentials-wildcard"),
    ("Access-Control-Expose-Headers", "aceh-credentials-wildcard"),
)


def _bare_item(value):
    """The token of a structured field item, without its parameters.

    COOP, COEP and CORP are structured field items: a token optionally followed
    by `; name=value` parameters. The reporting integration uses one of those to
    name a report group -- `same-origin; report-to="coop"` selects exactly the
    policy `same-origin` does.
    """
    return value.split(";")[0].strip().lower()


def _item_parameter(value, name):
    """The value of one parameter of a structured field item, or None.

    Reads the reporting group out of `same-origin; report-to="coop"`. Parameter
    values here are strings, so the quotes are part of the syntax and not part
    of the name; a bare token is accepted too, since a server that omits the
    quotes has still said which group it means.
    """
    for parameter in value.split(";")[1:]:
        key, separator, parameter_value = parameter.partition("=")
        if not separator or key.strip().lower() != name:
            continue
        return parameter_value.strip().strip('"') or None
    return None


def _analyze_coop(value):
    bare = _bare_item(value)
    if bare in COOP_PARTIAL_VALUES:
        return [Finding("Cross-Origin-Opener-Policy", "coop-partial-support", {"value": value.strip()})]
    # Browsers fall back to unsafe-none for unrecognised values, so an invalid
    # value and an explicit unsafe-none are the same defect.
    if bare not in COOP_VALUES:
        return [
            Finding(
                "Cross-Origin-Opener-Policy",
                "coop-unsafe-none",
                {"value": value.strip()},
            )
        ]
    return []


def _analyze_coep(value):
    bare = _bare_item(value)
    if bare not in COEP_VALUES:
        return [
            Finding(
                "Cross-Origin-Embedder-Policy",
                "coep-invalid",
                {"value": value.strip()},
            )
        ]
    # unsafe-none is the state a document is already in without the header, so
    # setting it explicitly opts into nothing.
    if bare == "unsafe-none":
        return [Finding("Cross-Origin-Embedder-Policy", "coep-unsafe-none")]
    return []


def _analyze_corp(value):
    bare = _bare_item(value)
    if bare not in CORP_VALUES:
        return [
            Finding(
                "Cross-Origin-Resource-Policy",
                "corp-invalid",
                {"value": value.strip()},
            )
        ]
    # cross-origin permits exactly what no header at all permits.
    if bare == "cross-origin":
        return [Finding("Cross-Origin-Resource-Policy", "corp-cross-origin")]
    return []


def _analyze_acao(value):
    origin = value.strip()
    if origin.lower() == "null":
        return [Finding("Access-Control-Allow-Origin", "acao-null")]
    # The header carries one origin or the wildcard. A list is rejected outright,
    # which fails closed, but it also means the CORS the operator configured is
    # not happening at all.
    if "," in origin or len(origin.split()) > 1:
        return [
            Finding(
                "Access-Control-Allow-Origin",
                "acao-multiple-origins",
                {"value": origin},
            )
        ]
    if origin == "*":
        return [Finding("Access-Control-Allow-Origin", "acao-wildcard")]
    if not _is_serialized_origin(origin):
        return [
            Finding(
                "Access-Control-Allow-Origin",
                "acao-invalid-origin",
                {"value": origin},
            )
        ]
    return []


def _analyze_acac(value):
    """Whether the credentials this header grants are the ones browsers read.

    Fetch's CORS check ends `If credentials is \\`true\\`, then return success`,
    against the byte string and nothing else, so `True` denies exactly what it
    was written to allow.

    A value that does not mean yes in any casing is left alone. `false` behaves
    as the absent header does, which is what whoever wrote it asked for -- only
    a near miss of `true` says an intention was thwarted.
    """
    credentials = value.strip()
    if credentials != "true" and credentials.lower() == "true":
        return [
            Finding(
                "Access-Control-Allow-Credentials",
                "acac-ineffective",
                {"value": credentials},
            )
        ]
    return []


def _analyze_acam(value):
    """Methods allowed here that no browser will ever ask for.

    Reported in the canonical upper case whatever the response wrote, because
    the match is case-insensitive in both engines: `trace` and `TRACE` are one
    fact about the configuration, not two.
    """
    methods = sorted(
        {method.strip().upper() for method in value.split(",") if method.strip().lower() in FORBIDDEN_METHODS}
    )
    if not methods:
        return []
    return [
        Finding(
            "Access-Control-Allow-Methods",
            "acam-forbidden-method",
            {"methods": methods},
        )
    ]


def _analyze_acma(value):
    """Whether the preflight cache interval is one a browser can read.

    delta-seconds, and neither engine repairs anything else: Chromium falls back
    to its five-second default when the value will not parse
    (`preflight_result.cc:61`), Firefox stops at the first non-digit and caches
    the preflight not at all (`nsCORSListenerProxy.cpp:1399`).

    A negative value is not a defect. Both read it as "do not cache this
    preflight" -- Chromium says so in a comment -- so it is a configuration, and
    an oversized one is silently clamped rather than refused.
    """
    seconds = value.strip()
    digits = seconds.removeprefix("-")
    # isdigit() alone accepts superscripts and non-ASCII digit forms that
    # Python's own int() reads as numbers and no engine's parser does.
    if digits.isascii() and digits.isdigit():
        return []
    return [Finding("Access-Control-Max-Age", "acma-invalid", {"value": seconds})]


def _is_serialized_origin(value):
    """Whether a browser could ever match this against a request's origin.

    Every engine compares this header with the requesting origin as a byte
    string and does nothing else with it -- Chromium
    `*allow_origin_header != origin.Serialize()`, Firefox
    `!allowedOriginHeader.Equals(origin)`, WebKit
    `accessControlOriginString != securityOriginString`. So the question is not
    whether the value parses as a URL; it is whether it can equal a serialized
    origin, which is `scheme://host[:port]` and nothing else.

    Deliberately structural, and deliberately not a URL parser. The scheme is
    not checked against a list because `moz-extension://` and its kin are real
    origins that appear in real configurations, and the host is not validated
    because IDN and punycode cannot be judged from the value alone -- getting
    either wrong costs a false positive on a working site, which is the one
    outcome worth avoiding most.
    """
    scheme, separator, rest = value.partition("://")
    if not separator or not scheme or not rest:
        return False
    # A path, query or fragment cannot appear in a serialized origin, and
    # neither can userinfo: none of them survives serialization, so a value
    # carrying one matches nothing. The bare trailing slash is the common case.
    if any(character in rest for character in "/?#@"):
        return False
    # Wildcards are not a thing CORS has ever supported. Chromium is explicit:
    # url_canon_host.cc gives '*' a lookup value of 0, so the host fails
    # canonicalisation and the value is not even a valid URL.
    if "*" in value:
        return False
    # Origins serialize lower-case and no engine folds case before comparing,
    # so a capitalised scheme or host can never match one.
    return value == value.lower()


def _seeks_isolation(present):
    """Whether COOP asks for cross-origin isolation.

    Only same-origin does: same-origin-allow-popups deliberately lets popups it
    opens keep their opener, which is why a browser will not set
    crossOriginIsolated for it.
    """
    value = _sole_value(present, "Cross-Origin-Opener-Policy")
    return value is not None and _bare_item(value) == "same-origin"


def _grants_isolation(present):
    """Whether COEP holds up its half of cross-origin isolation."""
    value = _sole_value(present, "Cross-Origin-Embedder-Policy")
    return value is not None and _bare_item(value) in ("require-corp", "credentialless")


def _analyze_isolation(present):
    """Findings about the COOP/COEP pair that neither header shows alone.

    Cross-origin isolation needs both halves. A COEP that opts in while COOP
    does not is a cost with no benefit: the page pays for subresources that must
    opt in, and still gets no crossOriginIsolated.
    """
    if _grants_isolation(present) and not _seeks_isolation(present):
        return [Finding("Cross-Origin-Embedder-Policy", "coep-no-isolation")]
    return []


def _grants_credentials(present):
    """Whether the response says credentialed cross-origin requests are wanted.

    The byte string `true` and nothing else, because that is the comparison the
    CORS check makes. Any other value leaves every credentialed request failing,
    which is the absent header's behaviour, so the response has asked for
    nothing and no pairing with it can be contradicted.

    Note this is about the *response's* intent. Whether credentials are actually
    in play is the request's `credentials mode`, which nothing here can see --
    but a response sending this header is a response that meant them to be.
    """
    acac = _sole_value(present, "Access-Control-Allow-Credentials")
    return acac is not None and acac.strip() == "true"


def _shares_credentials_with_everyone(present):
    """Whether the response asks for the one CORS pairing browsers refuse."""
    acao = _sole_value(present, "Access-Control-Allow-Origin")
    return acao is not None and acao.strip() == "*" and _grants_credentials(present)


def _analyze_cors(present):
    """Findings about the CORS headers that none of them shows alone."""
    findings = []

    # A repeated header is one value to a browser: the CORS check *gets*
    # Access-Control-Allow-Origin, and getting joins repeats with `, `. So two
    # origins that are each valid arrive at the byte comparison as one string
    # that is no origin at all -- including two copies of the same one.
    origins = _lookup_all(present, "Access-Control-Allow-Origin")
    if len(origins) > 1:
        findings.append(
            Finding(
                "Access-Control-Allow-Origin",
                "acao-multiple-origins",
                {"value": ", ".join(origin.strip() for origin in origins)},
            )
        )

    if not _grants_credentials(present):
        return findings

    if _shares_credentials_with_everyone(present):
        findings.append(Finding("Access-Control-Allow-Origin", "acao-credentials-wildcard"))
    for name, code in CREDENTIALS_WILDCARD_CODES:
        value = _sole_value(present, name)
        if value is not None and value.strip() == "*":
            findings.append(Finding(name, code))
    return findings
