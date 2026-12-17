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
import sys

import pytest

from http_security_test.cli import commands, options, outcome
from http_security_test.exchange import Exchange, host
from http_security_test.message import Request, Response


def parse(argv):
    return options.build_parser().parse_args(argv)


# Fixtures verified 2026-08-21 against the analyser at 357 tests passing, and
# re-verified 2026-12-15 when rp-missing dropped to a note: HARDENED yields
# notes only; WARNS swaps its Referrer-Policy for no-referrer-when-downgrade,
# which adds exactly one warning (rp-no-referrer-when-downgrade) and still no
# error -- test_the_warning_fixture_carries_exactly_one_warning pins that, so
# a re-rating cannot silently leave it warning-free again; NO_RP drops the
# header, for tests about a header the inventories list as missing; adding `Access-Control-Allow-Origin: null` adds one error
# (acao-null). Do NOT use a bare `Server: nginx` response as a warning-only
# fixture -- over https it raises hsts-missing, which is an error.
HARDENED = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    (
        "Content-Security-Policy",
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    ),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
]
WARNS = [
    ("Referrer-Policy", "no-referrer-when-downgrade") if pair[0] == "Referrer-Policy" else pair for pair in HARDENED
]
NO_RP = [pair for pair in HARDENED if pair[0] != "Referrer-Policy"]
ERRORS = WARNS + [("Access-Control-Allow-Origin", "null")]


def ok(target, url=None, status=200, pairs=None, hops=()):
    # Every caller passes a full URL as `target` (do_scan's own _targets()
    # always produces one), so the old `"https://%s/" % target` fallback
    # built "https://https://a.test//" and exchange.host() of THAT returns
    # "https" -- not the intended hostname. The URL is the one fact only the
    # source can supply and analyze() derives both host and scheme from it
    # (via exchange.request.url), driving the HSTS preload lookup among other
    # things -- so a malformed default silently untested that path in every
    # fixture that relies on it.
    #
    # A (facts, exchange) pair, matching what live.fetch() now yields:
    # `facts` is the run's own record (cli/outcome.py's Run), `exchange` is
    # the analyser's own Request/Response pair. Built with from_parts, so
    # both carry no raw bytes and no fidelity -- ordinary, uncaptured fixtures.
    real_url = url or (target if "://" in target else "https://%s/" % target)
    facts = outcome.Run(
        kind="live",
        target=target,
        url=real_url,
        status=status,
        reason="OK",
        hops=hops,
    )
    ex = Exchange(
        Request.from_parts(url=real_url),
        Response.from_parts(
            status=status,
            reason="OK",
            headers=list(HARDENED if pairs is None else pairs),
        ),
    )
    return facts, ex


def source_of(*items):
    """A fake input source: hands back whatever it was built with, per target."""
    by_target = {}
    for item in items:
        facts, _exchange = item
        by_target.setdefault(facts.target, []).append(item)

    def source(target, _options):
        return tuple(by_target.get(target, ()))

    return source


def test_a_clean_run_exits_zero(capsys):
    code = commands.do_scan(parse(["scan", "https://a.test/"]), source=source_of(ok("https://a.test/")))
    assert code == 0
    assert "a.test" in capsys.readouterr().out


def test_findings_alone_do_not_change_the_exit_code(capsys):
    # A pentester with `set -e` must not have the script die because a site has
    # findings -- even error-level ones. CI opts in with --fail-on.
    item = ok("https://a.test/", pairs=ERRORS)
    code = commands.do_scan(parse(["scan", "https://a.test/"]), source=source_of(item))
    capsys.readouterr()
    assert code == 0


def test_fail_on_error_exits_one_when_an_error_finding_is_present(capsys):
    item = ok("https://a.test/", pairs=ERRORS)
    code = commands.do_scan(parse(["scan", "--fail-on", "error", "https://a.test/"]), source=source_of(item))
    capsys.readouterr()
    assert code == 1


def test_fail_on_error_exits_zero_when_only_warnings_are_present(capsys):
    item = ok("https://a.test/", pairs=WARNS)
    code = commands.do_scan(
        parse(["scan", "--fail-on", "error", "https://a.test/"]),
        source=source_of(item),
    )
    capsys.readouterr()
    assert code == 0


def test_a_failed_target_exits_three(capsys):
    def source(target, _options):
        return ((outcome.Failure(target, "dns", "no such host"), None),)

    code = commands.do_scan(parse(["scan", "https://nope.test/"]), source=source)
    assert code == 3
    assert "dns" in capsys.readouterr().err


def test_an_operational_failure_beats_a_finding(capsys):
    # 3 beats 1: a partial run is a more serious fact than a finding, because
    # it means the answer is incomplete.
    bad = ok("https://a.test/", pairs=ERRORS)

    def source(target, _options):
        if target == "https://a.test/":
            return (bad,)
        return ((outcome.Failure(target, "timeout", "timed out"), None),)

    code = commands.do_scan(
        parse(["scan", "--fail-on", "error", "https://a.test/", "https://b.test/"]),
        source=source,
    )
    capsys.readouterr()
    assert code == 3


def test_the_scope_banner_prints_before_anything_else(capsys):
    # The scope line is diagnostic, not report: it goes to stderr, ungated by
    # whether the terminal report itself is shown, per the spec's "diagnostics,
    # the preload note and per-target failures all go to stderr."
    commands.do_scan(parse(["scan", "https://a.test/"]), source=source_of(ok("https://a.test/")))
    first = capsys.readouterr().err.splitlines()[0]
    assert first.startswith("scope:")
    assert "derived from targets" in first


def test_an_explicit_scope_is_not_labelled_derived(capsys):
    commands.do_scan(
        parse(["scan", "--scope", "a.test", "https://a.test/"]),
        source=source_of(ok("https://a.test/")),
    )
    assert "derived from targets" not in capsys.readouterr().err


def test_json_to_stdout_suppresses_the_terminal_report(capsys):
    commands.do_scan(
        parse(["scan", "-j", "https://a.test/"]),
        source=source_of(ok("https://a.test/")),
    )
    out = capsys.readouterr().out
    document = json.loads(out)  # the whole of stdout must be one JSON document
    assert document["schema"] == 1
    assert "scope:" not in out
    assert "===" not in out


def _findings_of(text_out):
    return json.loads(text_out)["results"][0]["report"]["response"]["findings"]


def test_json_omits_each_finding_message_by_default(capsys):
    commands.do_scan(
        parse(["scan", "-j", "https://a.test/"]),
        source=source_of(ok("https://a.test/", pairs=NO_RP)),
    )
    findings = _findings_of(capsys.readouterr().out)
    assert findings  # NO_RP raises rp-missing, so the line below is not vacuous
    assert all("message" not in finding for finding in findings)


def test_messages_puts_the_sentence_back_in_json(capsys):
    commands.do_scan(
        parse(["scan", "-j", "--messages", "https://a.test/"]),
        source=source_of(ok("https://a.test/", pairs=NO_RP)),
    )
    findings = _findings_of(capsys.readouterr().out)
    assert findings
    assert all("message" in finding for finding in findings)
    assert {f["message"] for f in findings if f["code"] == "rp-missing"} == {"missing"}


def test_an_explicit_json_stdout_follows_the_same_default(capsys):
    # -o json:- is the long spelling of -j and goes through the same loop.
    commands.do_scan(
        parse(["scan", "-o", "json:-", "https://a.test/"]),
        source=source_of(ok("https://a.test/", pairs=NO_RP)),
    )
    findings = _findings_of(capsys.readouterr().out)
    assert findings
    assert all("message" not in finding for finding in findings)


def test_output_all_keeps_the_sentence_everywhere_but_json(tmp_path, capsys):
    # ERRORS, not NO_RP: rp-missing's sentence is the one word "missing",
    # which the code `rp-missing` and the inventory's `missing:` label also
    # contain, so an assertion on it passes with the sentence stripped. The
    # acao-null sentence has a phrase nothing else in a text report carries.
    phrase = "any sandboxed iframe or data: URL"
    prefix = str(tmp_path / "run")
    commands.do_scan(
        parse(["scan", "-oA", prefix, "https://a.test/"]),
        source=source_of(ok("https://a.test/", pairs=ERRORS)),
    )
    text_file = (tmp_path / "run.txt").read_text(encoding="utf-8")
    assert "Access-Control-Allow-Origin" in text_file and phrase in text_file
    sarif_texts = [r["message"]["text"] for r in json.loads((tmp_path / "run.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]]
    assert any(t.startswith("Access-Control-Allow-Origin: ") and phrase in t for t in sarif_texts)
    json_findings = json.loads((tmp_path / "run.json").read_text(encoding="utf-8"))["results"][0]["report"]["response"][
        "findings"
    ]
    assert json_findings
    assert all("message" not in finding for finding in json_findings)
    # The terminal is a renderer, not a writer, and never reads the flag.
    assert phrase in capsys.readouterr().out


def test_the_scope_banner_still_prints_with_j(capsys):
    # -j is exactly the mode where nothing else records what the guard was:
    # the run document carries no scope record, and the banner used to be
    # gated by the same `show` flag that -j turns off. It must survive on
    # stderr while stdout stays one parseable JSON document.
    commands.do_scan(
        parse(["scan", "-j", "https://a.test/"]),
        source=source_of(ok("https://a.test/")),
    )
    captured = capsys.readouterr()
    assert captured.err.splitlines()[0].startswith("scope:")
    document = json.loads(captured.out)
    assert document["schema"] == 1


def test_output_files_are_written_and_the_terminal_still_prints(tmp_path, capsys):
    path = tmp_path / "evidence.json"
    commands.do_scan(
        parse(["scan", "-o", "json:%s" % path, "https://a.test/"]),
        source=source_of(ok("https://a.test/")),
    )
    captured = capsys.readouterr()
    assert "scope:" in captured.err
    assert "===" in captured.out  # the terminal report itself still shows
    assert json.loads(path.read_text(encoding="utf-8"))["schema"] == 1


def test_output_all_writes_every_implemented_format(tmp_path, capsys):
    prefix = tmp_path / "run"
    commands.do_scan(
        parse(["scan", "-oA", str(prefix), "https://a.test/"]),
        source=source_of(ok("https://a.test/")),
    )
    capsys.readouterr()
    assert (tmp_path / "run.json").exists()
    assert (tmp_path / "run.txt").exists()


def test_ignore_cookie_is_reserved_and_refused(capsys):
    # Reserved-and-documented, like the sarif/ndjson output formats: a flag
    # that parses and silently does nothing is worse than one that says so.
    code = commands.do_scan(
        parse(["scan", "--ignore-cookie", "AWSALB", "https://a.test/"]),
        source=source_of(ok("https://a.test/")),
    )
    assert code == 2
    assert "--ignore-cookie" in capsys.readouterr().err


def test_oA_without_a_space_degrades_to_a_loud_usage_error(capsys):
    # argparse reads `-oArun` as `-o Arun`; format resolution then rejects it.
    # Loud, not silent, which is the acceptable outcome -- pinned so it stays so.
    code = commands.do_scan(
        parse(["scan", "-oArun", "https://a.test/"]),
        source=source_of(ok("https://a.test/")),
    )
    assert code == 2
    assert "Arun" in capsys.readouterr().err


def test_min_level_filters_the_terminal_but_not_the_file(tmp_path, capsys):
    path = tmp_path / "evidence.json"
    commands.do_scan(
        parse(
            [
                "scan",
                "--min-level",
                "error",
                "-q",
                "-o",
                "json:%s" % path,
                "https://a.test/",
            ]
        ),
        source=source_of(ok("https://a.test/", pairs=NO_RP)),
    )
    terminal = capsys.readouterr().out
    document = json.loads(path.read_text(encoding="utf-8"))
    findings = document["results"][0]["report"]["response"]["findings"]
    # The evidence file is complete; the terminal is filtered. `-q` drops the
    # inventories, so this assertion is about the findings list alone -- the
    # `missing` table legitimately names Referrer-Policy either way, which is
    # what the companion test below pins.
    assert any(f["code"] == "rp-missing" for f in findings)
    assert "Referrer-Policy" not in terminal


def test_min_level_never_filters_an_inventory(capsys):
    # Inventories are facts, findings are judgments, and nothing is withheld
    # from an inventory because of what it contains. So a header that
    # --min-level suppresses from the findings list must still appear in the
    # `missing` table.
    commands.do_scan(
        parse(["scan", "--min-level", "error", "https://a.test/"]),
        source=source_of(ok("https://a.test/", pairs=NO_RP)),
    )
    terminal = capsys.readouterr().out
    assert "missing:" in terminal
    assert "Referrer-Policy" in terminal


def test_a_bare_host_target_becomes_https(capsys):
    seen = []

    def source(target, _options):
        seen.append(target)
        return (ok(target),)

    commands.do_scan(parse(["scan", "a.test"]), source=source)
    capsys.readouterr()
    assert seen == ["https://a.test"]


def test_a_bare_host_reaches_sarif_as_an_absolute_uri(tmp_path, capsys):
    # SARIF's analysisTarget.uri is result["target"], and a consumer such as
    # GitHub code scanning reads a relative reference as a file path in the
    # repository -- so `example.com` there would point at a file. Only the
    # normalisation above prevents it; this pins that SARIF relies on it.
    path = tmp_path / "out.sarif"
    commands.do_scan(
        parse(["scan", "-o", "sarif:%s" % path, "a.test"]),
        source=lambda target, _options: (ok(target, pairs=WARNS),),
    )
    capsys.readouterr()
    results = json.loads(path.read_text())["runs"][0]["results"]
    assert results
    assert {result["analysisTarget"]["uri"] for result in results} == {"https://a.test"}


def test_the_plaintext_leg_is_analysed_as_insecure(capsys):
    # secure comes from this response's URL, not the typed target: HSTS
    # findings must stay suppressed on an http leg.
    item = ok("http://a.test/", url="http://a.test/", pairs=[("Server", "nginx")])
    # Over https this same response raises hsts-missing; over http it must not.
    commands.do_scan(parse(["scan", "-j", "http://a.test/"]), source=source_of(item))
    document = json.loads(capsys.readouterr().out)
    codes = [f["code"] for f in document["results"][0]["report"]["response"]["findings"]]
    assert "hsts-missing" not in codes


def test_a_scope_pattern_naming_a_file_is_warned_about(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.test").write_text("")
    commands.do_scan(
        parse(["scan", "--scope", "a.test", "https://a.test/"]),
        source=source_of(ok("https://a.test/")),
    )
    assert "quote" in capsys.readouterr().err


def test_a_dash_target_reads_targets_from_stdin(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", io.StringIO("a.test\n\nb.test\n"))
    seen = []

    def source(target, _options):
        seen.append(target)
        return (ok(target),)

    commands.do_scan(parse(["scan", "-"]), source=source)
    capsys.readouterr()
    assert seen == ["https://a.test", "https://b.test"]


def test_a_rate_limited_response_echoes_retry_after(capsys):
    item = ok(
        "https://a.test/",
        status=429,
        pairs=HARDENED + [("Retry-After", "120")],
    )
    commands.do_scan(parse(["scan", "https://a.test/"]), source=source_of(item))
    err = capsys.readouterr().err
    assert "429" in err
    assert "Retry-After: 120" in err


def test_an_ordinary_response_says_nothing_about_retrying(capsys):
    commands.do_scan(parse(["scan", "https://a.test/"]), source=source_of(ok("https://a.test/")))
    assert "Retry-After" not in capsys.readouterr().err


def test_an_unwritable_output_path_exits_three_with_a_message(tmp_path, capsys):
    path = tmp_path / "nonexistent-dir" / "x.json"  # parent dir does not exist
    code = commands.do_scan(
        parse(["scan", "-o", "json:%s" % path, "https://a.test/"]),
        source=source_of(ok("https://a.test/")),
    )
    assert code == 3
    err = capsys.readouterr().err
    assert "error: could not write" in err
    assert str(path) in err


def test_output_all_at_an_unwritable_prefix_exits_three(tmp_path, capsys):
    prefix = tmp_path / "nonexistent-dir" / "run"
    code = commands.do_scan(
        parse(["scan", "-oA", str(prefix), "https://a.test/"]),
        source=source_of(ok("https://a.test/")),
    )
    assert code == 3
    err = capsys.readouterr().err
    assert "error: could not write" in err
    # Both formats are attempted -- one bad path must not cost the other.
    assert str(prefix) + ".txt" in err
    assert str(prefix) + ".json" in err


def test_the_ok_fixture_builds_a_well_formed_url_not_a_doubled_scheme(capsys):
    # Regression pin for the fixture bug: the old default built
    # "https://https://a.test//" from a `target` that was already a full URL,
    # and exchange.host() of that malformed URL returns "https", not "a.test".
    commands.do_scan(
        parse(["scan", "-j", "https://a.test/"]),
        source=source_of(ok("https://a.test/")),
    )
    document = json.loads(capsys.readouterr().out)
    assert document["results"][0]["source"]["url"] == "https://a.test/"


def test_host_reaches_report_as_the_true_hostname(monkeypatch, capsys):
    # The URL is one of exactly the facts only the source can supply, and
    # report() derives host (and scheme, for the HSTS preload lookup) from
    # exchange.request.url -- so this pins that do_scan forwards the source's
    # exchange to report() untouched, rather than rebuilding one from a
    # malformed URL.
    captured = {}
    real_report = commands.report

    def spy(exchange, **kwargs):
        captured["url"] = exchange.request.url
        return real_report(exchange, **kwargs)

    monkeypatch.setattr(commands, "report", spy)
    commands.do_scan(parse(["scan", "https://a.test/"]), source=source_of(ok("https://a.test/")))
    capsys.readouterr()
    assert host(captured["url"]) == "a.test"


def test_the_scope_in_force_reaches_the_fetcher(capsys):
    seen = {}

    def source(target, options):
        seen["patterns"] = options.patterns
        return (ok(target),)

    commands.do_scan(parse(["scan", "https://a.test/"]), source=source)
    capsys.readouterr()
    assert seen["patterns"] == ("a.test", "*.a.test")


def test_a_withheld_hop_is_reported_by_count_never_by_name(capsys):
    hop = outcome.Hop("https://a.test/", 302, "http://a.test/x", True, None, 2)
    argv = ["scan", "-H", "Authorization: Bearer s3cret", "https://a.test/"]
    commands.do_scan(parse(argv), source=source_of(ok("https://a.test/", hops=(hop,))))
    err = capsys.readouterr().err
    assert "http://a.test/x" in err
    assert "2 -H header(s) withheld" in err
    assert "Authorization" not in err
    assert "s3cret" not in err


def test_send_headers_over_http_reaches_the_fetcher(capsys):
    seen = []

    def source(target, options):
        seen.append(options.send_headers_over_http)
        return (ok(target),)

    commands.do_scan(parse(["scan", "https://a.test/"]), source=source)
    commands.do_scan(parse(["scan", "--send-headers-over-http", "https://a.test/"]), source=source)
    capsys.readouterr()
    assert seen == [False, True]


def test_a_verbatim_cookie_is_noted_on_stderr(capsys):
    facts, item = ok("https://a.test/")
    facts = facts._replace(cookie_verbatim=True)
    argv = ["scan", "-H", "Cookie: sid=s3cret; sid=other", "https://a.test/"]
    commands.do_scan(parse(argv), source=source_of((facts, item)))
    err = capsys.readouterr().err
    lines = [line for line in err.splitlines() if "repeats a name" in line]
    assert len(lines) == 1
    assert lines[0].startswith("https://a.test/: ")
    assert "s3cret" not in err


ERROR_HINT = "the headers analysed are this error response's, which may differ from the application's"


@pytest.mark.parametrize("status", [400, 404, 500])
def test_an_error_status_prints_the_hint_and_exits_zero(status, capsys):
    code = commands.do_scan(parse(["scan", "https://a.test/"]), source=source_of(ok("https://a.test/", status=status)))
    err = capsys.readouterr().err
    assert "https://a.test/: HTTP %d -- %s" % (status, ERROR_HINT) in err
    assert code == 0


@pytest.mark.parametrize("status", [200, 302, 399, None])
def test_a_non_error_status_prints_no_hint(status, capsys):
    commands.do_scan(parse(["scan", "https://a.test/"]), source=source_of(ok("https://a.test/", status=status)))
    assert ERROR_HINT not in capsys.readouterr().err


@pytest.mark.parametrize("status", [429, 503])
def test_a_rate_limited_status_prints_only_the_retry_note(status, capsys):
    commands.do_scan(parse(["scan", "https://a.test/"]), source=source_of(ok("https://a.test/", status=status)))
    err = capsys.readouterr().err
    assert "come back later" in err
    assert ERROR_HINT not in err


def test_the_warning_fixture_carries_exactly_one_warning():
    from http_security_test import report

    findings = report(ok("https://a.test/", pairs=WARNS)[1])["response"]["findings"]
    assert [f["code"] for f in findings if f["level"] == "warning"] == ["rp-no-referrer-when-downgrade"]
    assert not [f for f in findings if f["level"] == "error"]
