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

"""The whole run as one plain-data document.

`report` holds the library's document quoted verbatim and unmutated. That is
the structural move everything else depends on: the analyser's ruling that a
response does not know where it came from stays literally true, and the run
facts sit in a sibling `source` key instead of being spliced in. It also keeps
the two contracts separable -- `schema` versions this envelope, `tool.version`
versions what is inside it.

`source.kind` is where a new input format shows up: a HAR result reads
{"kind": "har", "file": ..., "entry": 12, ...} in the same slot. The
polymorphism lives in the document rather than the call graph, which is why
there is no source registry.
"""

import copy
import datetime

from . import meta

# Incremented only on a breaking change. Consumers ignore keys they do not
# know. A version belongs to a serialised artifact, and this subpackage is what
# writes files that outlive the process -- report() returns a dict and owns no
# version of its own.
SCHEMA_VERSION = 1


def timestamp(moment=None):
    """An instant as ISO 8601 UTC with a trailing Z."""
    if moment is None:
        moment = datetime.datetime.now(datetime.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _hop(hop):
    """One redirect as wire data. `from` is a keyword, hence origin/destination."""
    row = {
        "from": hop.origin,
        "code": hop.code,
        "to": hop.destination,
        "followed": bool(hop.followed),
    }
    if hop.refused:
        row["refused"] = hop.refused
    # Present only when non-zero, as `refused` is present only when it applies:
    # a key that is almost always 0 would be noise on every hop of every run.
    if getattr(hop, "withheld", 0):
        row["withheld"] = hop.withheld
    return row


def analysed(facts, report):
    """One analysed exchange as a result object.

    `facts` is the run's own record of the fetch -- `cli/outcome.py`'s `Run`,
    or anything else carrying the same `kind`, `target`, `url`, `status`,
    `reason` and `hops` names, plus an optional `method`. `report` is the
    library's document, unmutated; the two are kept apart on purpose, per the
    module docstring.

    `method` is read through `getattr` rather than named directly, because the
    sentence above promises this reads names off anything that carries them --
    a caller's own facts object written before the field existed must not
    start raising.

    The full redirect chain is repeated on every result derived from a target
    rather than stored once. NDJSON is a reserved output format, and an NDJSON
    line that needs a sibling line to be understood is a broken format.
    """
    source = {"kind": facts.kind, "url": facts.url}
    if facts.status is not None:
        source["status"] = facts.status
    if facts.reason:
        source["reason"] = facts.reason
    if getattr(facts, "method", None):
        source["method"] = facts.method
    source["hops"] = [_hop(hop) for hop in facts.hops]
    return {
        "outcome": "ok",
        "target": facts.target,
        "source": source,
        "report": report,
    }


def failed(failure):
    """One target that could not be fetched.

    In the same list as the successes, not a parallel one: a consumer diffing
    two runs has to see that a target was attempted and did not answer.
    """
    return {
        "outcome": "failed",
        "target": failure.target,
        "failure": {"kind": failure.kind, "message": failure.message},
    }


def run_document(results, started, finished):
    """The envelope. `results` are already-built result objects, in order.

    Order is contractual -- targets as given, hops in chain order -- for the
    same reason the analyser's tables are tuples and not sets.

    Deliberately absent: the command line. It carries `-H 'Authorization: ...'`
    and proxy credentials, and redacting means guessing at secrets. The precise
    provenance record is the --raw request head, which already carries a
    credential warning.
    """
    return {
        "schema": SCHEMA_VERSION,
        "tool": {"name": meta.TOOL_NAME, "version": meta.tool_version()},
        "run": {"started": started, "finished": finished},
        "results": list(results),
    }


def without_blobs(document):
    """The document with every raw blob and fidelity claim removed.

    `--raw` names an output concern -- its help says "include the base64 raw
    blobs" -- so the stripping belongs here, at write time, rather than in
    live.py at capture time. A writer that needs the bytes to derive something
    it does not itself emit (the SARIF header projection) can still read them.

    A deep copy, because `-oA` renders one document several times and a writer
    that stripped in place would empty the blobs for every writer after it.

    Absent beats empty: a `request` block whose only content was the blob is
    deleted rather than left as `{}`, which is what keeps a file written
    without `--raw` byte-identical to what capture-time gating produced.
    """
    stripped = copy.deepcopy(document)
    for result in stripped.get("results", []):
        report = result.get("report")
        if not report:
            continue
        for message in ("response", "request"):
            block = report.get(message)
            if block is None:
                continue
            block.pop("raw", None)
            block.pop("fidelity", None)
            if not block:
                del report[message]
    return stripped


def without_messages(document):
    """The document with every finding's `message` removed.

    `--messages` names an output concern the way `--raw` does: a JSON file is
    machine input, and the key is a predicate the consumer rebuilds as
    `header: message` (the catalog's convention), so the json writer drops it
    unless asked. The stripping belongs here, at write time, and never in
    the analyser: `report()` keeps its `message=True` default and the run
    document always carries the sentences, which is what the text and SARIF
    writers render.

    A deep copy, for the same reason as `without_blobs()`: `-oA` renders one
    document several times.

    Only findings are touched. A failed result's `failure.message` is the
    run's own record of what went wrong, not a catalog sentence, and stays.
    The `request` block is reached too, for the day it carries findings.
    """
    stripped = copy.deepcopy(document)
    for result in stripped.get("results", []):
        report = result.get("report")
        if not report:
            continue
        for message in ("response", "request"):
            block = report.get(message)
            if block is None:
                continue
            for finding in block.get("findings", []):
                finding.pop("message", None)
    return stripped
