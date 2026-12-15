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

"""Permissions-Policy and the Feature-Policy it replaced.

Both delegate browser features to origins, in syntaxes that look nothing alike,
and only Chromium reads either as an HTTP header -- so the older one decides
something only when it stands alone.
"""

from .findings import Finding
from .message import _lookup, _lookup_all


def permissions_policy_features(present):
    """The features a Permissions-Policy header sets, or an empty set.

    What the old header's declarations are measured against: Chromium's
    PermissionsPolicyParser::ParseHeader keeps the Permissions-Policy
    declaration for a feature both headers set and APPENDS every
    Feature-Policy declaration the new header does not name -- a merge, not
    a replacement. So the old header decides nothing for exactly these.
    """
    value = _joined_permissions_policy(present)
    if value is None or not _is_sf_dictionary(value.strip()):
        # Dropped whole by the browser (see _is_sf_dictionary), so it
        # overrides nothing and every old-header declaration is live.
        return set()
    return set(parse_permissions_policy(value))


def _joined_permissions_policy(present):
    """The Permissions-Policy header as the browser reads it, or None.

    Chromium's GetResponseHeader joins a repeated header with ", " before the
    dictionary parse -- RFC 9110 section 5.3 folding, which a structured
    field dictionary is defined to survive -- so two headers together
    override what one alone would not, and one bad value drops them all.
    """
    values = _lookup_all(present, "Permissions-Policy")
    return ", ".join(values) if values else None


# RFC 8941 character classes, as sets so that an exhausted cursor -- the empty
# string -- is never found "in" one the way it is in any str.
_SF_KEY_START = frozenset("abcdefghijklmnopqrstuvwxyz*")
_SF_KEY_CHAR = _SF_KEY_START | frozenset("0123456789_-.")
_SF_DIGIT = frozenset("0123456789")
_SF_TOKEN_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ*")
_SF_TCHAR = _SF_TOKEN_START | _SF_DIGIT | frozenset("!#$%&'+-.^_`|~:/")
_SF_BASE64 = _SF_TOKEN_START - {"*"} | _SF_DIGIT | frozenset("+/=")


class _NotStructured(Exception):
    pass


class _SFCursor:
    """RFC 8941 section 4.2, as a yes/no walk over one field value.

    A validating parse and nothing more: it builds no value, because the one
    question asked of it is whether a browser keeps the header at all. Blink
    parses Permissions-Policy with net::structured_headers::ParseDictionary and
    returns an empty policy on any error, so a single bad byte drops the whole
    header -- which is why pp-invalid, the narrowing of fp-wildcard and
    fp-conflicts all have to agree on this answer, and why it lives in one
    place. Reporting-Endpoints and Integrity-Policy are dictionaries too and
    carry their own checks today; the day one of them wants this, it moves to a
    module of its own.
    """

    def __init__(self, text):
        self.text = text
        self.at = 0

    def peek(self):
        return self.text[self.at] if self.at < len(self.text) else ""

    def take(self):
        char = self.peek()
        self.at += 1
        return char

    def skip(self, chars):
        while self.peek() and self.peek() in chars:
            self.at += 1

    def dictionary(self):
        self.skip(" ")
        while self.at < len(self.text):
            self.key()
            if self.peek() == "=":
                self.take()
                self.inner_list() if self.peek() == "(" else self.item()
            else:
                self.parameters()
            self.skip(" \t")
            if self.at >= len(self.text):
                return
            if self.take() != ",":
                raise _NotStructured
            self.skip(" \t")
            if self.at >= len(self.text):
                raise _NotStructured  # a trailing comma

    def key(self):
        if self.peek() not in _SF_KEY_START:
            raise _NotStructured
        self.take()
        self.skip(_SF_KEY_CHAR)

    def inner_list(self):
        self.take()  # (
        while True:
            self.skip(" ")
            if self.peek() == ")":
                self.take()
                self.parameters()
                return
            self.item()
            if self.peek() not in (" ", ")"):
                raise _NotStructured

    def item(self):
        self.bare_item()
        self.parameters()

    def parameters(self):
        while self.peek() == ";":
            self.take()
            self.skip(" ")
            self.key()
            if self.peek() == "=":
                self.take()
                self.bare_item()

    def bare_item(self):
        char = self.peek()
        if char == "-" or char in _SF_DIGIT:
            self.number()
        elif char == '"':
            self.string()
        elif char in _SF_TOKEN_START:
            self.take()
            self.skip(_SF_TCHAR)
        elif char == ":":
            self.take()
            self.skip(_SF_BASE64)
            if self.take() != ":":
                raise _NotStructured
        elif char == "?":
            self.take()
            if self.take() not in ("0", "1"):
                raise _NotStructured
        else:
            raise _NotStructured

    def number(self):
        if self.peek() == "-":
            self.take()
        if self.peek() not in _SF_DIGIT:
            raise _NotStructured
        integer, fraction, decimal = 0, 0, False
        while True:
            char = self.peek()
            if char in _SF_DIGIT:
                self.take()
                if decimal:
                    fraction += 1
                else:
                    integer += 1
            elif char == "." and not decimal:
                self.take()
                decimal = True
            else:
                break
        if decimal and not (integer <= 12 and 1 <= fraction <= 3):
            raise _NotStructured
        if not decimal and integer > 15:
            raise _NotStructured

    def string(self):
        self.take()  # "
        while True:
            char = self.take()
            if char == "":
                raise _NotStructured
            if char == "\\":
                if self.take() not in ('"', "\\"):
                    raise _NotStructured
            elif char == '"':
                return
            elif not 0x20 <= ord(char) <= 0x7E:
                raise _NotStructured


def _is_sf_dictionary(value):
    """Whether `value` parses as an RFC 8941 Dictionary -- whether, that is, a
    browser keeps a Permissions-Policy header carrying it at all."""
    try:
        _SFCursor(value).dictionary()
    except _NotStructured:
        return False
    return True


def parse_permissions_policy(value):
    """Parse a Permissions-Policy header into a {feature: [allowlist item, ...]} mapping.

    Feature names are lowercased; allowlist items keep their case, because
    origins are compared as written. An empty allowlist `()` yields [], and `*`
    yields ["*"]. Repeated features keep the last one, which is what the
    structured field syntax the header is built on requires of parsers.
    Chunks that are not `feature=allowlist` are skipped: call analyze() to learn
    that the header is malformed.
    """
    policy = {}
    for chunk in value.split(","):
        name, sep, allowlist = chunk.partition("=")
        name = name.strip().lower()
        if not sep or not name:
            continue
        allowlist = allowlist.strip()
        if allowlist.startswith("(") and allowlist.endswith(")"):
            allowlist = allowlist[1:-1]
        policy[name] = [item.strip('"') for item in allowlist.split()]
    return policy


def _analyze_pp(value):
    stripped = value.strip()

    # Structured field parsing is all-or-nothing: one unparseable byte and the
    # browser drops the whole header, so a syntax error is never partial. The
    # question is asked of the real grammar (_is_sf_dictionary), not of the
    # shape of each comma-separated piece: `camera` alone is a valid Boolean
    # member Blink reads as an empty allowlist, while `geolocation=('self')`
    # has every `=` in place and is dropped for the quotes.
    if not _is_sf_dictionary(stripped):
        # Feature-Policy, the predecessor, separated features with semicolons
        # and quoted its allowlist keywords. That spelling still turns up in
        # Permissions-Policy headers, where it parses as nothing at all.
        if ";" in stripped or "'" in stripped:
            return [Finding("Permissions-Policy", "pp-legacy-syntax", {"value": stripped})]
        # The member that fails on its own, for the sentence -- or the whole
        # value when each parses alone and only their joining is wrong.
        chunks = [chunk.strip() for chunk in stripped.split(",")]
        broken = [chunk for chunk in chunks if not _is_sf_dictionary(chunk)]
        return [Finding("Permissions-Policy", "pp-invalid", {"item": broken[0] if broken else stripped})]

    policy = parse_permissions_policy(stripped)
    if not policy:
        return [Finding("Permissions-Policy", "pp-empty")]

    wildcarded = sorted(name for name, allowlist in policy.items() if "*" in allowlist)
    if wildcarded:
        return [Finding("Permissions-Policy", "pp-wildcard", {"features": wildcarded})]

    return []


def parse_feature_policy(value):
    """Parse a Feature-Policy header into a {feature: [allowlist item, ...]} mapping.

    The predecessor syntax: features separated by semicolons, each followed by a
    space-separated allowlist. Feature names are lowercased and allowlist items
    are unquoted, so the result compares directly against
    parse_permissions_policy(). Repeated features keep the last, as there too.
    """
    policy = {}
    for chunk in value.split(";"):
        parts = chunk.split()
        if not parts:
            continue
        policy[parts[0].lower()] = [item.strip("'\"") for item in parts[1:]]
    return policy


def _allowlist(items):
    """An allowlist in the form the two syntaxes agree on.

    Feature-Policy spells "no origins" as 'none'; Permissions-Policy spells it
    as an empty list. They mean the same thing and must compare equal.
    """
    lowered = sorted(item.lower() for item in items)
    return [] if lowered == ["none"] else lowered


def _analyze_fp(value):
    # Superseded rather than dead: Chromium still enforces Feature-Policy, so a
    # page sending only this one is protected there and nowhere else. The
    # syntaxes differ, which is why pp-legacy-syntax exists for the reverse
    # mistake of writing this spelling under the new name.
    findings = [Finding("Feature-Policy", "fp-deprecated")]

    policy = parse_feature_policy(value)
    if not policy:
        findings.append(Finding("Feature-Policy", "fp-empty"))
        return findings

    wildcarded = sorted(name for name, allow in policy.items() if "*" in allow)
    if wildcarded:
        findings.append(Finding("Feature-Policy", "fp-wildcard", {"features": wildcarded}))

    return findings


def _analyze_policy_overlap(present):
    """Features both policy headers set, and set differently.

    Only Chromium reads either header, so there is no split between browsers
    here -- but there are two sources of truth for one policy, and which one
    wins is an implementation detail rather than something to depend on.
    """
    old = _lookup(present, "Feature-Policy")
    new = _joined_permissions_policy(present)
    # A new header the browser drops is not a second source of truth.
    if old is None or new is None or not _is_sf_dictionary(new.strip()):
        return []
    old_policy = parse_feature_policy(old)
    new_policy = parse_permissions_policy(new)
    disagree = sorted(
        name
        for name, allow in old_policy.items()
        if name in new_policy and _allowlist(allow) != _allowlist(new_policy[name])
    )
    if not disagree:
        return []
    return [Finding("Feature-Policy", "fp-conflicts", {"features": disagree})]
