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

import io
import json

import pytest

from http_security_test.cli import writers

RESOLVE_CASES = [
    ("json:out.json", ("json", "out.json")),
    ("text:notes.txt", ("text", "notes.txt")),
    ("json:-", ("json", "-")),
    ("report.json", ("json", "report.json")),
    ("notes.txt", ("text", "notes.txt")),
    ("notes.text", ("text", "notes.text")),
    ("REPORT.JSON", ("json", "REPORT.JSON")),
    # The Windows case: C is not a format name, so the colon is not a separator
    # and the extension decides.
    (r"C:\evidence\out.json", ("json", r"C:\evidence\out.json")),
    ("json:C:\\evidence\\out.json", ("json", "C:\\evidence\\out.json")),
    # An unrecognized head is a path, not an error: the same rule that keeps
    # `C:\out.json` safe applies here too, and no syntactic test can tell a
    # mistyped format prefix apart from a bare filename that contains a
    # colon -- `nope:out.json` and `note:doc.json` are structurally identical
    # despite one looking like a typo and the other looking deliberate.
    ("nope:out.json", ("json", "nope:out.json")),
    ("note:doc.json", ("json", "note:doc.json")),
    ("/home/user/my:file.json", ("json", "/home/user/my:file.json")),
    ("./weird:name.txt", ("text", "./weird:name.txt")),
]


@pytest.mark.parametrize("spec,expected", RESOLVE_CASES)
def test_resolve(spec, expected):
    assert writers.resolve(spec) == expected


@pytest.mark.parametrize("spec", ["-", "out", "out.csv", "json:", "nope:out"])
def test_unresolvable_specs_are_usage_errors(spec):
    with pytest.raises(writers.UsageError):
        writers.resolve(spec)


@pytest.mark.parametrize("spec", ["ndjson:out.ndjson", "out.ndjson"])
def test_reserved_formats_say_not_implemented_rather_than_invalid(spec):
    with pytest.raises(writers.UsageError) as caught:
        writers.resolve(spec)
    assert "not implemented" in str(caught.value)


def test_sarif_resolves_now_that_it_is_implemented():
    assert writers.resolve("sarif:out.sarif") == ("sarif", "out.sarif")
    assert writers.resolve("evidence.sarif") == ("sarif", "evidence.sarif")


def test_the_format_tables_agree():
    # FORMATS, RESERVED, EXTENSIONS and _WRITERS must all name the same
    # formats. Forgetting one when promoting sarif from RESERVED to FORMATS
    # would make write() raise KeyError mid -oA, after .txt is already on
    # disk -- this is what makes that KeyError unreachable while the tables
    # agree.
    assert set(writers._WRITERS) == set(writers.FORMATS)
    for name, fmt in writers.FORMATS.items():
        assert writers.EXTENSIONS.get(fmt.extension) == name
    for name, extension in writers.RESERVED.items():
        assert writers.EXTENSIONS.get(extension) == name


def test_no_single_letter_format_name():
    # This invariant is what makes `C:\out.json` unambiguous. A one-letter
    # format would make the drive letter look like a format prefix.
    for name in writers.KNOWN:
        assert len(name) > 1, "%r would make a Windows drive letter ambiguous" % name


def test_all_outputs_covers_every_implemented_format_in_a_stable_order():
    assert writers.all_outputs("run") == [
        ("text", "run.txt"),
        ("json", "run.json"),
        ("sarif", "run.sarif"),
    ]
    assert writers.all_outputs("run") == writers.all_outputs("run")


def test_all_outputs_omits_reserved_formats():
    paths = [path for _, path in writers.all_outputs("run")]
    assert not any(path.endswith(".ndjson") for path in paths)


def test_json_writer_emits_the_document_unchanged():
    document = {"schema": 1, "results": []}
    stream = io.StringIO()
    writers.write("json", document, stream)
    assert json.loads(stream.getvalue()) == document


BLOB = "SFRUUC8xLjEgMjAwIE9L"  # base64 of "HTTP/1.1 200 OK"


def _document_with_blobs():
    return {
        "schema": 1,
        "results": [
            {
                "outcome": "ok",
                "target": "example.com",
                "source": {"kind": "live", "url": "https://example.com/", "hops": []},
                "report": {
                    "response": {
                        "findings": [],
                        "inventory": {},
                        "references": {"headers": [], "taxonomy": []},
                        "raw": BLOB,
                        "fidelity": "reconstructed",
                    },
                    "request": {"raw": BLOB, "fidelity": "reconstructed"},
                },
            }
        ],
    }


def test_json_writer_withholds_blobs_unless_asked():
    stream = io.StringIO()
    writers.write("json", _document_with_blobs(), stream, blobs=False)
    report = json.loads(stream.getvalue())["results"][0]["report"]
    assert "raw" not in report["response"]
    assert "fidelity" not in report["response"]
    # Absent beats empty on the way out too: a request block whose only
    # content was the blob goes away rather than becoming {}, which is what
    # keeps a no---raw file byte-identical to what capture-time gating gave.
    assert "request" not in report


def test_json_writer_keeps_blobs_when_asked():
    stream = io.StringIO()
    writers.write("json", _document_with_blobs(), stream, blobs=True)
    report = json.loads(stream.getvalue())["results"][0]["report"]
    assert report["response"]["raw"] == BLOB
    assert report["request"]["raw"] == BLOB


def test_withholding_blobs_does_not_mutate_the_document():
    # -oA renders ONE document N times. A writer that stripped in place would
    # silently empty the blobs for every writer after it.
    document = _document_with_blobs()
    writers.write("json", document, io.StringIO(), blobs=False)
    assert document["results"][0]["report"]["response"]["raw"] == BLOB


def test_no_writer_leaks_a_blob_when_blobs_are_withheld():
    # Every registered format, so a writer added later cannot forget. ndjson
    # inherits this guard the day it leaves RESERVED.
    document = _document_with_blobs()
    for name in writers.FORMATS:
        stream = io.StringIO()
        writers.write(name, document, stream, blobs=False)
        assert BLOB not in stream.getvalue(), name


SENTENCE = "permits the null origin"


def _document_with_a_finding():
    return {
        "schema": 1,
        "results": [
            {
                "outcome": "ok",
                "target": "example.com",
                "source": {"kind": "live", "url": "https://example.com/", "status": 200, "hops": []},
                "report": {
                    "response": {
                        "findings": [
                            {
                                "header": "Access-Control-Allow-Origin",
                                "code": "acao-null",
                                "level": "error",
                                "data": {},
                                "consequences": ["cors-data-theft"],
                                "message": SENTENCE,
                            }
                        ],
                        "inventory": {},
                        "references": {"headers": [], "taxonomy": []},
                    }
                },
            }
        ],
    }


def _only_finding(stream):
    return json.loads(stream.getvalue())["results"][0]["report"]["response"]["findings"][0]


def test_json_writer_withholds_messages_unless_asked():
    stream = io.StringIO()
    writers.write("json", _document_with_a_finding(), stream, messages=False)
    finding = _only_finding(stream)
    assert "message" not in finding
    assert finding["code"] == "acao-null"


def test_json_writer_keeps_messages_when_asked():
    stream = io.StringIO()
    writers.write("json", _document_with_a_finding(), stream, messages=True)
    assert _only_finding(stream)["message"] == SENTENCE


def test_the_writer_itself_defaults_to_the_complete_document():
    # As with blobs: write() defaults to everything, and the CLI flag's
    # default is where the json file loses the key.
    stream = io.StringIO()
    writers.write("json", _document_with_a_finding(), stream)
    assert _only_finding(stream)["message"] == SENTENCE


def test_every_other_format_carries_the_sentence_whatever_messages_says():
    # text needs the predicate for its header column; SARIF requires
    # result.message. Neither reads the flag. Every registered format but
    # json, so a format added later cannot forget.
    for name in writers.FORMATS:
        if name == "json":
            continue
        stream = io.StringIO()
        writers.write(name, _document_with_a_finding(), stream, messages=False)
        assert SENTENCE in stream.getvalue(), name


def test_withholding_messages_does_not_mutate_the_document():
    document = _document_with_a_finding()
    writers.write("json", document, io.StringIO(), messages=False)
    assert document["results"][0]["report"]["response"]["findings"][0]["message"] == SENTENCE


def test_text_writer_never_emits_colour():
    document = {
        "results": [
            {
                "outcome": "failed",
                "target": "a.test",
                "failure": {"kind": "dns", "message": "nope"},
            }
        ]
    }
    stream = io.StringIO()
    writers.write("text", document, stream)
    assert "\033" not in stream.getvalue()
