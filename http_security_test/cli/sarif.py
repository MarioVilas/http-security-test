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

"""The run document as SARIF 2.1.0.

A projection, not an analysis: everything here is read off the document
`run_document()` built, and no finding is computed, filtered or re-rated on the
way through. `log()` returns a dict for the same reason `report()` does --
`writers.py` owns serialisation, and a dict is what a test can assert against
without parsing text back.

Section numbers are SARIF 2.1.0 errata01. The design and the reasoning behind
every omission live in `docs/designs/2026-09-10-sarif-output.md`; three
decisions are worth repeating here, where someone might "fix" them:

- **No `kind`.** A kind other than "fail" forces `level` to "none" (3.27.10),
  which would erase the published rating. `note` is a level, not a kind, and
  the two are different questions: `kind` asks what happened when the rule was
  evaluated, `level` asks how bad the problem found is.
- **No `messageStrings` / `arguments`.** SARIF placeholders are positional
  (3.11.5) and `arguments` is strings-only, so a list-valued field would cross
  as a joined string a consumer has to guess apart -- the same corruption
  `adaptors.from_requests()` exists to route around. `data` rides in a
  property bag instead, structurally unchanged.
- **No taxonomies.** CWE and CAPEC travel as `properties.tags`, because an
  external identifier's whole value is that another tool can match it, and the
  spec's taxonomy machinery wants MITRE's prose and a GUID we would invent.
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
# documents, which is the same permanence test references.py applies before
# putting a URL in a table.
SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"

SARIF_VERSION = "2.1.0"

_SEMVER = re.compile(r"^\d+\.\d+\.\d+$")

# Scheme name -> the tag prefix consumers match on.
_TAG_SCHEMES = {"CWE": "cwe", "CAPEC": "capec"}

# The one header a recipient may not fold. RFC 9110 5.3 makes folding
# semantics-preserving for a repeated field and names Set-Cookie as the
# exception -- "Since it cannot be combined into a single field value" -- and
# `path-value` admits a comma (RFC 6265 4.1.1), so rewriting dates into
# Max-Age would not make it safe either. Set-Cookie2 is absent deliberately:
# RFC 2965 quotes its attribute values and carries no unquoted dates, which is
# why Chromium leaves it out of IsNonCoalescingHeader() too.
#
# A POSITIVE exception list, so an unrecognised repeated header FOLDS, which is
# what RFC 9110 5.2 says its combined value already is. The suffix is the
# special case, not the default.
UNFOLDABLE = ("set-cookie",)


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


def _headers(pairs):
    """A SARIF headers object that does not lose a repeated header.

    The field is {name: string} -- one value per name -- so a header sent twice
    has no representation in it. Folding is the recipient's canonical view of a
    repeated field (RFC 9110 5.2 defines the combined value as exactly that
    comma concatenation, and 5.3 permits a recipient to write it "without
    changing the semantics of the message", saying "For consistency, use comma
    SP"), so everything folds except `Set-Cookie`, which takes an `[n]` suffix
    on its second and later occurrences.

    Note the restriction in 5.3 -- that a field's grammar must allow a list --
    binds SENDERS, not recipients. A recipient folds anything.

    The suffix separator is a space and brackets rather than `#`: `field-name`
    is a `token` and `tchar` includes `#` (RFC 9110 5.6.2), so `Set-Cookie#2`
    is a syntactically legal field name and would be ambiguous with a real
    header of that name. Nothing in `"(),/:;<=>?@[\\]{}` or SP is a tchar, so
    `Set-Cookie [2]` cannot collide with anything legal.

    The first occurrence keeps the plain name, so a consumer reading
    headers["Set-Cookie"] gets a true value rather than nothing.

    Lossless in the sense this container allows: every pair survives and a
    name's values keep their order. Interleaving BETWEEN names does not, and
    cannot -- an object has one slot per key.
    """
    projected = collections.OrderedDict()
    spelling = {}
    counts = collections.Counter()
    for name, value in pairs:
        lowered = name.lower()
        if lowered in UNFOLDABLE:
            # Suffixed keys take the FIRST occurrence's spelling, as folding
            # does, so `Set-Cookie [2]` does not depend on how line 2 was typed.
            counts[lowered] += 1
            seen = counts[lowered]
            first = spelling.setdefault(lowered, name)
            projected[first if seen == 1 else "%s [%d]" % (first, seen)] = value
        elif lowered in spelling:
            key = spelling[lowered]
            projected[key] = "%s, %s" % (projected[key], value)
        else:
            spelling[lowered] = name
            projected[name] = value
    return projected


def _pairs(blob, url=None):
    """The header pairs a base64 head carries, or () when there is none.

    Re-parsed through the library's own parsers rather than split here: `raw`
    is exactly what they accept, which is the documented property that makes an
    archived report re-analysable, and a second header parser living in `cli/`
    would be one more thing to keep in step forever.
    """
    if not blob:
        return ()
    data = base64.b64decode(blob)
    if url is None:
        return Response.from_bytes(data).headers
    return Request.from_bytes(data, url).headers


def _rule(code):
    """One finding code as a reportingDescriptor.

    No prose: `shortDescription`, `fullDescription` and `help` stay absent
    until the parked long-form descriptions exist, which is a catalog task
    rather than a writer one. What a rule carries today is its rating, where
    to read about the header, and the identifiers a consumer triages by.
    """
    rule = {"id": code, "defaultConfiguration": {"level": FINDING_SEVERITY[code]}}
    header = CODE_HEADER[code]
    url = header_url(header) if header else None
    if url:
        rule["helpUri"] = url
    # tags and consequences are always present, [] included, the same rule the
    # report schema applies to `data`: content this package derived is there
    # whether or not it has anything to say.
    properties = {"tags": [_tag(identifier) for identifier in taxonomy(code)]}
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
        # What was asked for, against what answered. Those are the two fields'
        # own definitions, and it lets one result record both.
        "analysisTarget": {"uri": scanned["target"]},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": source["url"]}}}],
        "webRequest": {"index": index},
        "webResponse": {"index": index},
        "properties": {
            "header": finding["header"],
            "data": finding["data"],
            "consequences": finding["consequences"],
        },
    }


def _web_request(scanned, blobs):
    """The request, cached once per target rather than once per finding.

    The chain and the source kind are facts about this fetch, so they live here
    and are stored once -- the run envelope repeats them per result because an
    NDJSON line has to stand alone, and SARIF has no such constraint.
    """
    source = scanned["source"]
    request = scanned["report"].get("request") or {}
    web = {"target": source["url"]}
    if source.get("method"):
        web["method"] = source["method"]
    pairs = _pairs(request.get("raw"), url=source["url"])
    if pairs:
        web["headers"] = _headers(pairs)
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

    No `protocol` or `version`: the run document does not carry the HTTP
    version, and the raw status line already has it wherever a blob is emitted.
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
    window = document.get("run", {})
    invocation = collections.OrderedDict()
    # Absent, never null: SARIF types both as date-time strings.
    for key, field in (("startTimeUtc", "started"), ("endTimeUtc", "finished")):
        if window.get(field) is not None:
            invocation[key] = window[field]
    invocation["executionSuccessful"] = not failed
    invocation["toolExecutionNotifications"] = [_notification(result) for result in failed]
    return invocation


def _driver(document, rules):
    """Who produced this, and every rule it knows.

    Takes the already-built rules rather than calling `_rules()` itself, so the
    catalog is built once per log even when `log()` also needs it to resolve
    each result's `ruleIndex`.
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
