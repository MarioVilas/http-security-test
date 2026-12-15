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

import copy
import json
import os
import pathlib
import subprocess
import sys

import pytest

from http_security_test import ESCALATABLE, FINDING_SEVERITY, header_url
from http_security_test.cli import outcome, sarif

SNAPSHOT = pathlib.Path(__file__).parent / "cli_sarif_snapshot.json"
ROOT = pathlib.Path(__file__).resolve().parent.parent

EMPTY = {
    "schema": 1,
    "tool": {"name": "http-security-test", "version": "0.1.0"},
    "run": {"started": "2026-09-14T10:00:00Z", "finished": "2026-09-14T10:00:01Z"},
    "results": [],
}


def _rules(document=EMPTY):
    return {rule["id"]: rule for rule in sarif.log(document)["runs"][0]["tool"]["driver"]["rules"]}


def test_the_log_declares_the_version_and_one_run():
    log = sarif.log(EMPTY)
    assert log["version"] == "2.1.0"
    assert log["$schema"] == sarif.SCHEMA_URI
    assert len(log["runs"]) == 1


def test_every_code_is_a_rule_in_sorted_order():
    ids = [rule["id"] for rule in sarif.log(EMPTY)["runs"][0]["tool"]["driver"]["rules"]]
    # A floor, not an inventory of the array: every finding code appears, and
    # the array is not promised to contain ONLY finding codes -- inventory or
    # pass results would add rules later. So this asserts containment, never
    # equality of length.
    assert set(FINDING_SEVERITY).issubset(ids)
    assert ids == sorted(ids)


def test_each_rule_carries_its_default_level():
    rules = _rules()
    for code, level in FINDING_SEVERITY.items():
        assert rules[code]["defaultConfiguration"]["level"] == level


def test_a_rule_points_at_its_header_documentation():
    rules = _rules()
    csp = rules["csp-unsafe-inline"]
    assert csp["helpUri"] == header_url("Content-Security-Policy")
    assert csp["properties"]["header"] == "Content-Security-Policy"
    # duplicate-headers is about the response, not any one header, so
    # CODE_HEADER is None for it and there is nothing to link. Absent beats
    # empty: no header key, no helpUri.
    assert "helpUri" not in rules["duplicate-headers"]
    assert "header" not in rules["duplicate-headers"]["properties"]


def test_taxonomy_identifiers_become_recognisable_tags():
    assert "external/cwe/cwe-079" in _rules()["csp-unsafe-inline"]["properties"]["tags"]
    # Four digits are not padded further.
    assert sarif._tag("CWE-1021") == "external/cwe/cwe-1021"
    assert sarif._tag("CAPEC-63") == "external/capec/capec-063"


def test_every_rule_carries_tags_and_consequences_even_when_empty():
    # The report schema's rule: content this package DERIVED is always there,
    # [] included, so a consumer never tests for the key.
    for rule in sarif.log(EMPTY)["runs"][0]["tool"]["driver"]["rules"]:
        assert isinstance(rule["properties"]["tags"], list)
        assert isinstance(rule["properties"]["consequences"], list)


def test_escalatable_codes_say_their_level_is_a_floor():
    # defaultConfiguration.level cannot express "a floor, not a verdict", and a
    # consumer recomputing from the default reads every laddered cookie
    # finding a rung or two too quiet.
    rules = _rules()
    for code in ESCALATABLE:
        assert rules[code]["properties"]["escalatable"] is True
    plain = next(code for code in sorted(FINDING_SEVERITY) if code not in ESCALATABLE)
    assert "escalatable" not in rules[plain]["properties"]


def test_no_result_carries_a_kind():
    # SARIF 3.27.10: a kind other than "fail" forces level to "none", which
    # would erase the published rating. kind stays absent everywhere.
    for result in sarif.log(EMPTY)["runs"][0].get("results", []):
        assert "kind" not in result


def test_every_failure_kind_is_a_declared_notification_descriptor():
    driver = sarif.log(EMPTY)["runs"][0]["tool"]["driver"]
    declared = {entry["id"] for entry in driver["notifications"]}
    assert declared == set(outcome.FAILURE_KINDS)


def test_the_invocation_reports_the_run_window_and_success():
    invocation = sarif.log(EMPTY)["runs"][0]["invocations"][0]
    assert invocation["startTimeUtc"] == "2026-09-14T10:00:00Z"
    assert invocation["endTimeUtc"] == "2026-09-14T10:00:01Z"
    assert invocation["executionSuccessful"] is True
    assert invocation["toolExecutionNotifications"] == []


def test_an_unknown_run_window_is_omitted_rather_than_null():
    # SARIF types startTimeUtc/endTimeUtc as date-time strings; null fails
    # validation. A document with no `run` block -- a test, or a future
    # `read` verb -- says nothing about when, so the keys are absent.
    document = {key: value for key, value in EMPTY.items() if key != "run"}
    invocation = sarif.log(document)["runs"][0]["invocations"][0]
    assert "startTimeUtc" not in invocation
    assert "endTimeUtc" not in invocation
    assert invocation["executionSuccessful"] is True


def test_a_failed_target_becomes_a_tool_execution_notification():
    # A failure is a runtime condition, not a finding: nothing was analysed,
    # so there is no result to rate.
    document = dict(
        EMPTY,
        results=[
            {
                "outcome": "failed",
                "target": "nope.test",
                "failure": {"kind": "dns", "message": "no such host"},
            }
        ],
    )
    invocation = sarif.log(document)["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    notification = invocation["toolExecutionNotifications"][0]
    assert notification["descriptor"]["id"] == "dns"
    assert "nope.test" in notification["message"]["text"]
    assert notification["level"] == "error"


RESPONSE_HEAD = "SFRUUC8xLjEgMjAwIE9LDQpTZXJ2ZXI6IG5naW54DQo="  # HTTP/1.1 200 OK\r\nServer: nginx
REQUEST_HEAD = "R0VUIC8gSFRUUC8xLjENCkhvc3Q6IHd3dy5leGFtcGxlLmNvbQ0KVXNlci1BZ2VudDogaHN0DQoNCg=="

SCANNED = {
    "schema": 1,
    "tool": {"name": "http-security-test", "version": "0.1.0"},
    "run": {"started": "2026-09-14T10:00:00Z", "finished": "2026-09-14T10:00:01Z"},
    "results": [
        {
            "outcome": "ok",
            "target": "https://example.com",
            "source": {
                "kind": "live",
                "url": "https://www.example.com/",
                "status": 200,
                "reason": "OK",
                "method": "GET",
                "hops": [
                    {
                        "from": "https://example.com",
                        "code": 301,
                        "to": "https://www.example.com/",
                        "followed": True,
                    }
                ],
            },
            "report": {
                "response": {
                    "findings": [
                        {
                            "header": "Content-Security-Policy",
                            "code": "csp-unsafe-inline",
                            "level": "error",
                            "data": {"directives": ["script-src"]},
                            "consequences": ["xss"],
                            "message": "present but allows unsafe-inline in script-src",
                        }
                    ],
                    "inventory": {},
                    "references": {"headers": [], "taxonomy": []},
                    "raw": RESPONSE_HEAD,
                    "fidelity": "reconstructed",
                },
                "request": {"raw": REQUEST_HEAD, "fidelity": "reconstructed"},
            },
        }
    ],
}


def _only_result(document=SCANNED, blobs=True):
    return sarif.log(document, blobs=blobs)["runs"][0]["results"][0]


def test_one_result_per_finding_naming_its_rule():
    result = _only_result()
    assert result["ruleId"] == "csp-unsafe-inline"
    assert result["level"] == "error"
    rules = sarif.log(SCANNED)["runs"][0]["tool"]["driver"]["rules"]
    assert rules[result["ruleIndex"]]["id"] == "csp-unsafe-inline"


def test_the_message_carries_the_header_as_its_subject():
    # describe() returns a continuation ("present but allows...") that the
    # terminal renders beside a header column. SARIF has no column.
    assert _only_result()["message"]["text"] == (
        "Content-Security-Policy: present but allows unsafe-inline in script-src"
    )


def test_a_finding_with_no_message_falls_back_to_its_code():
    # report(message=False) drops the sentence; text.py falls back the same way.
    document = copy.deepcopy(SCANNED)
    del document["results"][0]["report"]["response"]["findings"][0]["message"]
    assert _only_result(document)["message"]["text"] == (
        "Content-Security-Policy: csp-unsafe-inline"
    )


def test_the_target_asked_for_and_the_url_that_answered_are_both_recorded():
    result = _only_result()
    assert result["analysisTarget"]["uri"] == "https://example.com"
    location = result["locations"][0]["physicalLocation"]["artifactLocation"]
    assert location["uri"] == "https://www.example.com/"


def test_the_finding_data_crosses_structurally_unchanged():
    # A property bag is additionalProperties: true, so the list stays a list --
    # which message.arguments, being strings-only, could not manage.
    properties = _only_result()["properties"]
    assert properties["data"] == {"directives": ["script-src"]}
    assert properties["consequences"] == ["xss"]
    assert properties["header"] == "Content-Security-Policy"


def test_the_request_and_response_are_cached_once_and_referenced():
    run_block = sarif.log(SCANNED)["runs"][0]
    result = run_block["results"][0]
    assert run_block["webRequests"][result["webRequest"]["index"]]["method"] == "GET"
    assert run_block["webResponses"][result["webResponse"]["index"]]["statusCode"] == 200
    assert run_block["webResponses"][0]["reasonPhrase"] == "OK"


def test_sarif_carries_withheld_on_the_hop():
    document = copy.deepcopy(SCANNED)
    document["results"][0]["source"]["hops"][0]["withheld"] = 2
    request = sarif.log(document)["runs"][0]["webRequests"][0]
    assert request["properties"]["hops"][0]["withheld"] == 2


def test_the_redirect_chain_rides_on_the_request_not_on_every_finding():
    run_block = sarif.log(SCANNED)["runs"][0]
    request = run_block["webRequests"][0]
    assert request["properties"]["kind"] == "live"
    assert request["properties"]["hops"][0]["code"] == 301
    assert "hops" not in run_block["results"][0]["properties"]


def test_the_response_headers_are_projected_from_the_captured_head():
    response = sarif.log(SCANNED)["runs"][0]["webResponses"][0]
    assert response["headers"]["Server"] == "nginx"


def test_blobs_are_withheld_but_the_projection_survives():
    # The whole point of decoupling capture from emission.
    response = sarif.log(SCANNED, blobs=False)["runs"][0]["webResponses"][0]
    assert "raw" not in response.get("properties", {})
    assert response["headers"]["Server"] == "nginx"


def test_blobs_are_emitted_when_asked():
    response = sarif.log(SCANNED, blobs=True)["runs"][0]["webResponses"][0]
    assert response["properties"]["raw"] == RESPONSE_HEAD
    assert response["properties"]["fidelity"] == "reconstructed"


def test_a_failed_target_produces_no_result_and_no_cached_exchange():
    document = dict(
        SCANNED,
        results=[
            {
                "outcome": "failed",
                "target": "nope.test",
                "failure": {"kind": "dns", "message": "no such host"},
            }
        ],
    )
    run_block = sarif.log(document)["runs"][0]
    assert run_block["results"] == []
    assert run_block["webRequests"] == []


def test_repeated_headers_fold_with_comma_space():
    # RFC 9110 5.2: a repeated field's combined value IS the comma
    # concatenation. 5.3: "For consistency, use comma SP."
    pairs = [
        ("Content-Security-Policy", "default-src 'self'"),
        ("Content-Security-Policy", "script-src 'none'"),
    ]
    assert sarif._headers(pairs) == {
        "Content-Security-Policy": "default-src 'self', script-src 'none'"
    }


def test_set_cookie_is_suffixed_rather_than_folded():
    # RFC 9110 5.3 names Set-Cookie the exception that cannot be combined, and
    # path-value admits a comma (RFC 6265 4.1.1), so no rewriting saves it.
    pairs = [("Set-Cookie", "a=1; Path=/"), ("Set-Cookie", "b=2; Path=/")]
    assert sarif._headers(pairs) == {
        "Set-Cookie": "a=1; Path=/",
        "Set-Cookie [2]": "b=2; Path=/",
    }


def test_the_suffix_keeps_the_first_spelling_like_folding_does():
    # Field names are case-insensitive, so a server mixing spellings is legal.
    # Each occurrence's own spelling would make the keys a consumer must look
    # up depend on how every line was typed; `Set-Cookie [2]` must find the
    # second cookie however the server spelled it.
    pairs = [("Set-Cookie", "a=1"), ("set-cookie", "b=2"), ("SET-COOKIE", "c=3")]
    assert list(sarif._headers(pairs)) == ["Set-Cookie", "Set-Cookie [2]", "Set-Cookie [3]"]


def test_the_suffix_cannot_collide_with_a_real_header_name():
    # tchar includes "#" (RFC 9110 5.6.2), so `Set-Cookie#2` would be a legal
    # field name and therefore ambiguous with a real header. A space and
    # brackets are not tchar, so this spelling cannot collide with anything.
    key = list(sarif._headers([("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")]))[1]
    assert " [" in key and "#" not in key


def test_folding_is_case_insensitive_but_keeps_the_first_spelling():
    pairs = [("X-Thing", "one"), ("x-thing", "two")]
    assert sarif._headers(pairs) == {"X-Thing": "one, two"}


def test_the_projection_round_trips_every_header_back():
    """Lossless in the sense a {name: string} object can be.

    Every (name, value) pair survives and a name's values keep their relative
    order. Interleaving BETWEEN names does not survive and cannot: an object
    has one slot per key, so folding puts all of a name's values at its first
    appearance. The comparison is therefore per name, not over the flat list --
    the input below is deliberately interleaved to pin that distinction.
    """
    pairs = [
        ("Server", "nginx"),
        ("Content-Security-Policy", "default-src 'self'"),
        ("Set-Cookie", "a=1"),
        ("Content-Security-Policy", "script-src 'none'"),
        ("Set-Cookie", "b=2"),
    ]
    recovered = {}
    for key, value in sarif._headers(pairs).items():
        name = key.split(" [")[0].lower()
        if name in sarif.UNFOLDABLE:
            recovered.setdefault(name, []).append(value)
        else:
            recovered[name] = value.split(", ")
    expected = {}
    for name, value in pairs:
        expected.setdefault(name.lower(), []).append(value)
    assert recovered == expected


@pytest.mark.parametrize(
    "version,expected",
    [
        ("0.1.0", "0.1.0"),
        ("1.2.3", "1.2.3"),
        ("0+source", None),
        ("0.1", None),
    ],
)
def test_semantic_version_is_only_claimed_when_it_is_one(version, expected):
    # tool_version() answers "0+source" from a source checkout, which is not
    # semver. semanticVersion promises a format; version promises only
    # "whatever the component natively provides".
    assert sarif._semantic(version) == expected


def test_sarif_bytes_are_identical_across_hash_seeds(tmp_path):
    """Cross-process, because a set iterates the same way twice in one process.

    An in-process double render cannot fail on the bug this guards against -- a
    set of strings iterated into the output reorders per PROCESS, not per call.
    """
    script = tmp_path / "render.py"
    script.write_text(
        "import json, sys\n"
        "from tests.test_cli_sarif import SCANNED\n"
        "from http_security_test.cli import sarif\n"
        "json.dump(sarif.log(SCANNED), sys.stdout, indent=2)\n",
        encoding="utf-8",
    )
    rendered = set()
    for seed in ("0", "12345"):
        env = dict(os.environ, PYTHONHASHSEED=seed, PYTHONPATH=str(ROOT))
        done = subprocess.run(
            [sys.executable, str(script)], env=env, capture_output=True, check=True
        )
        rendered.add(done.stdout)
    assert len(rendered) == 1


def test_sarif_snapshot_matches():
    """The whole document, pinned, so a key reorder is a diff someone reads.

    Regenerate deliberately and read the diff:
        UPDATE_SARIF_SNAPSHOT=1 python -m pytest tests/ -k sarif_snapshot
    """
    produced = json.dumps(sarif.log(SCANNED), indent=2) + "\n"
    if os.environ.get("UPDATE_SARIF_SNAPSHOT"):
        SNAPSHOT.write_text(produced, encoding="utf-8")
    assert SNAPSHOT.read_text(encoding="utf-8") == produced
