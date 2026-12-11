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

import email.message
import http.client
import http.server
import io
import socket
import ssl
import threading
import urllib.error
import urllib.request

import pytest

from http_security_test.cli import live, outcome
from http_security_test.exchange import Exchange
from http_security_test.message import mapping

OPTIONS = live.Options(
    method="GET",
    headers=[],
    user_agent="test-agent",
    timeout=5.0,
    insecure=False,
    proxy=None,
    no_redirect=False,
    max_redirects=10,
    patterns=("example.com", "*.example.com"),
)


class FakeResponse:
    def __init__(self, url, status=200, reason="OK", pairs=()):
        self.url = url
        self.status = status
        self.code = status
        self.reason = reason
        self.version = 11
        self.headers = email.message.Message()
        for name, value in pairs:
            self.headers.add_header(name, value)
        self.closed = False

    def read(self, size=None):
        return b""

    def close(self):
        self.closed = True


class FakeOpener:
    def __init__(self, result):
        self.result = result
        self.request = None

    def open(self, request, timeout=None):
        self.request = request
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


# urllib.request.AbstractHTTPHandler.do_open wraps only h.request() (connect
# and send) in `except OSError as err: raise URLError(err)`; h.getresponse()
# sits outside that guard, so anything it raises -- BadStatusLine,
# RemoteDisconnected -- propagates bare, never wrapped in URLError. Verified
# empirically against two loopback servers (a garbage status line, a bare
# close). So the connect-phase cases below (gaierror, ConnectionRefusedError,
# TimeoutError, the ssl errors) stay URLError-wrapped -- that really is what
# urllib raises for them -- while the two response-phase cases are bare. Do
# not "tidy" these into one consistent shape.
CLASSIFY_CASES = [
    (urllib.error.URLError(socket.gaierror(-2, "Name or service not known")), "dns"),
    (
        urllib.error.URLError(ConnectionRefusedError(111, "Connection refused")),
        "refused",
    ),
    (urllib.error.URLError(TimeoutError("timed out")), "timeout"),
    (urllib.error.URLError(socket.timeout("timed out")), "timeout"),
    (
        urllib.error.URLError(ConnectionResetError(104, "Connection reset by peer")),
        "reset",
    ),
    (urllib.error.URLError(ssl.SSLCertVerificationError("bad cert")), "tls"),
    (urllib.error.URLError(ssl.SSLError("handshake failure")), "tls"),
    (http.client.BadStatusLine("garbage"), "protocol"),
    (urllib.error.URLError(ValueError("something else")), "other"),
    (ValueError("not even a URLError"), "other"),
]


@pytest.mark.parametrize("error,kind", CLASSIFY_CASES)
def test_classify(error, kind):
    assert live.classify(error) == kind
    assert kind in outcome.FAILURE_KINDS


def test_remote_disconnected_is_a_reset():
    # It subclasses both ConnectionResetError and BadStatusLine; the reset
    # branch must win, so do NOT add a separate RemoteDisconnected branch --
    # it would be unreachable. Bare, not URLError-wrapped: urllib's
    # do_open wraps only what h.request() raises, and getresponse() sits
    # outside that guard, so this arrives exactly as constructed here.
    assert live.classify(http.client.RemoteDisconnected("closed")) == "reset"


def test_an_http_error_is_a_response_not_a_failure():
    error = urllib.error.HTTPError("https://a.test/", 403, "Forbidden", None, None)
    assert live.classify(error) is None


def test_fetch_returns_an_iterable_of_one_facts_and_exchange_pair():
    opener = FakeOpener(FakeResponse("https://example.com/", pairs=[("Server", "nginx")]))
    result = live.fetch("https://example.com/", OPTIONS, opener=opener)
    assert len(result) == 1
    facts, item = result[0]
    assert isinstance(facts, outcome.Run)
    assert isinstance(item, Exchange)
    assert facts.kind == "live"
    assert facts.target == "https://example.com/"
    assert facts.status == 200


def test_fetch_hands_over_headers_the_library_can_read():
    opener = FakeOpener(FakeResponse("https://example.com/", pairs=[("Server", "nginx"), ("Server", "b")]))
    _facts, item = live.fetch("https://example.com/", OPTIONS, opener=opener)[0]
    # mapping() keeps duplicates as a list under a lowercased name, and the
    # response's headers are the raw (name, value) pairs -- duplicates intact
    # -- rather than an already-deduped dict.
    assert mapping(item.response.headers)["server"] == ["nginx", "b"]


def test_fetch_sends_the_user_agent_and_extra_headers():
    options = OPTIONS._replace(headers=["X-Test: yes", "Cookie: a=1"])
    opener = FakeOpener(FakeResponse("https://example.com/"))
    live.fetch("https://example.com/", options, opener=opener)
    sent = opener.request
    assert sent.get_header("User-agent") == "test-agent"
    assert sent.get_header("X-test") == "yes"
    assert sent.get_header("Cookie") == "a=1"


def test_fetch_treats_an_error_status_as_a_response():
    # A real body, as urllib always supplies: on 3.9 an HTTPError built with
    # fp=None cannot even be closed.
    error = urllib.error.HTTPError("https://example.com/", 403, "Forbidden", None, io.BytesIO())
    error.headers = email.message.Message()
    opener = FakeOpener(error)
    facts, _item = live.fetch("https://example.com/", OPTIONS, opener=opener)[0]
    assert facts.status == 403


def test_fetch_turns_a_transport_error_into_a_classified_failure():
    opener = FakeOpener(urllib.error.URLError(socket.gaierror(-2, "no such host")))
    result = live.fetch("https://nope.test/", OPTIONS, opener=opener)
    assert len(result) == 1
    facts, item = result[0]
    assert isinstance(facts, outcome.Failure)
    assert item is None
    assert facts.kind == "dns"
    assert facts.target == "https://nope.test/"


def test_raw_blobs_are_always_captured_and_the_writer_withholds_them():
    # --raw names an output concern ("include the base64 raw blobs"), so it
    # cannot also decide what the run records. The SARIF header projection is
    # derived from a head that a file written without --raw never contains.
    opener = FakeOpener(FakeResponse("https://example.com/"))
    _facts, item = live.fetch("https://example.com/", OPTIONS, opener=opener)[0]
    assert item.response.raw.startswith("HTTP/1.1 200 OK")
    assert item.request.raw.startswith("GET / HTTP/1.1")
    # Reconstructed, never "capture": urllib does not expose wire bytes, so
    # raw_head()/raw_request() rebuild an approximation. That was already true
    # under --raw and is unchanged by capturing unconditionally.
    assert item.response.fidelity == "reconstructed"
    assert item.request.fidelity == "reconstructed"


def test_raw_blobs_round_trip_through_the_library_parser():
    from http_security_test import parse_raw_headers

    opener = FakeOpener(FakeResponse("https://example.com/", pairs=[("Server", "nginx")]))
    _facts, item = live.fetch("https://example.com/", OPTIONS, opener=opener)[0]
    assert parse_raw_headers(item.response.raw)["server"] == ["nginx"]
    # Both messages go through from_parts() now, which keeps `raw` as
    # whatever text live.py handed it rather than converting to bytes the way
    # from_bytes() does -- Request.raw is a str here, the same as
    # Response.raw already was.
    assert item.request.raw.startswith("GET / HTTP/1.1")
    # live.py never captures wire bytes -- urllib does not expose them, and
    # raw_head()/raw_request() only rebuild an approximation (missing
    # Accept-Encoding, Connection: close, etc.). The reconstruction is always
    # built (--raw only decides whether a writer emits it), never a capture, so
    # both messages are labelled "reconstructed" -- never "capture" for bytes
    # that were reassembled rather than actually crossing the wire.
    assert item.response.fidelity == "reconstructed"
    assert item.request.fidelity == "reconstructed"


def test_the_analyser_reads_the_live_headers_not_the_reassembled_head():
    # A flag that controls evidence must not also control the analysis.
    # --raw no longer reaches live.py at all (capture is unconditional and
    # the writers filter), so what remains to pin is the half that can still
    # regress: headers must come from response.headers.items(), never from a
    # re-parse of the reassembled `raw` text.
    # Before the fix, --raw made the response headers reach the analyser by
    # re-parsing raw_head()'s reassembled text through Response.from_bytes(),
    # which has its own obs-fold handling and need not agree with
    # email.message.Message's -- so the same response could be analysed two
    # different ways depending only on whether --raw was passed. Headers now
    # always come from response.headers.items(); the reassembled text is
    # attached only as the `raw` blob.
    #
    # The fixture has to actually exercise that divergence or the assertion
    # holds by accident on both code paths. An obs-folded value does: this
    # package's own email.message.Message keeps it verbatim, byte for byte
    # (verified separately), while raw_head()'s reassembly serialises it back
    # onto the wire and a re-parse through Response.from_bytes() -> _parse_head()
    # sees a continuation line and rejoins it with a single space, dropping the
    # CRLF and the tab. Plain values round-trip identically either way and
    # would let this test pass even against the pre-fix code -- see the
    # mutation log in the fix report.
    response = FakeResponse(
        "https://example.com/",
        pairs=[("Server", "nginx\r\n\tbuilt-from-source")],
    )
    _facts, captured = live.fetch("https://example.com/", OPTIONS, opener=FakeOpener(response))[0]
    # Pinned against reassembly specifically: the live value survives with
    # its CRLF and tab intact, not rejoined into one line.
    assert captured.response.headers == (("Server", "nginx\r\n\tbuilt-from-source"),)


def test_the_request_object_is_built_from_options_not_the_reassembled_text():
    # The same defect, on the request side. Before the fix, --raw decided
    # whether the analysed Request carried a method and headers at all:
    # Request.from_parts(url=url) when --raw was off left method=None and
    # headers=(), while Request.from_bytes(raw_request_text, url=url,
    # fidelity="reconstructed") when --raw was on parsed both back out of the
    # reassembled text. Nothing analyses request headers yet, so this was
    # latent -- but it is exactly the asymmetry already fixed on the response
    # side. method and headers now come from options and url always, and
    # --raw no longer reaches live.py at all.
    #
    # The fixture has to carry something a broken implementation would
    # visibly get wrong: empty options.headers would match headers=() by
    # coincidence, so this adds one via -H. method is checked too, since the
    # pre-fix defect left it None outright rather than merely differently
    # formatted.
    options = OPTIONS._replace(headers=["X-Test: yes"])
    response = FakeResponse("https://example.com/")
    _facts, captured = live.fetch("https://example.com/", options, opener=FakeOpener(response))[0]
    assert captured.request.method == "GET"
    assert dict(captured.request.headers)["X-Test"] == "yes"
    # Capture is unconditional (--raw only decides whether a WRITER emits the
    # bytes), and never a capture claim, per raw_request()'s docstring.
    assert captured.request.fidelity == "reconstructed"
    assert captured.request.raw.startswith("GET / HTTP/1.1")


def test_the_chain_follows_an_in_scope_redirect():
    chain = live._Chain(("example.com", "*.example.com"))
    request = urllib.request.Request("https://example.com/")
    result = chain.redirect_request(request, None, 302, "Found", email.message.Message(), "https://www.example.com/")
    assert result is not None
    assert chain.hops[-1].followed is True


def test_the_chain_refuses_an_out_of_scope_redirect():
    chain = live._Chain(("example.com", "*.example.com"))
    request = urllib.request.Request("https://example.com/")
    result = chain.redirect_request(request, None, 302, "Found", email.message.Message(), "https://evil.test/")
    assert result is None
    assert chain.hops[-1].followed is False
    assert chain.hops[-1].refused == "scope"
    assert chain.hops[-1].destination == "https://evil.test/"


def test_the_chain_records_a_refusal_when_redirects_are_off():
    chain = live._Chain(("example.com",), follow=False)
    request = urllib.request.Request("https://example.com/")
    assert (
        chain.redirect_request(
            request,
            None,
            301,
            "Moved",
            email.message.Message(),
            "https://example.com/x",
        )
        is None
    )
    assert chain.hops[-1].refused == "no-redirect"


def test_build_opener_installs_a_proxy_for_both_schemes():
    options = OPTIONS._replace(proxy="http://127.0.0.1:8080")
    opener, chain = live.build_opener(options)
    proxies = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert len(proxies) == 1
    assert proxies[0].proxies["https"] == "http://127.0.0.1:8080"
    assert chain.patterns == options.patterns


def test_build_opener_disables_verification_only_when_insecure():
    # The default opener also carries an HTTPSHandler with a context, so the
    # test has to look at verify_mode rather than at whether one exists. Before
    # 3.12 that default handler's context is None, which also means verifying.
    def verify_modes(options):
        opener, _ = live.build_opener(options)
        handlers = [h for h in opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]
        return [h._context.verify_mode for h in handlers if h._context is not None]

    assert ssl.CERT_NONE not in verify_modes(OPTIONS)
    assert ssl.CERT_NONE in verify_modes(OPTIONS._replace(insecure=True))


def test_the_chain_stops_at_the_redirect_limit():
    chain = live._Chain(("*.example.com", "example.com"), limit=1)
    request = urllib.request.Request("https://example.com/")
    chain.redirect_request(request, None, 302, "Found", email.message.Message(), "https://a.example.com/")
    chain.redirect_request(request, None, 302, "Found", email.message.Message(), "https://b.example.com/")
    assert chain.hops[-1].refused == "max-redirects"


class _LoopingRedirectHandler(http.server.BaseHTTPRequestHandler):
    """302s between /a and /b forever -- a redirect loop with no natural end."""

    def do_GET(self):
        other = "/b" if self.path == "/a" else "/a"
        self.send_response(302)
        self.send_header("Location", other)
        self.end_headers()

    def log_message(self, *args, **kwargs):
        pass  # keep test output quiet


def test_max_redirects_above_ten_is_honoured_past_urllibs_own_ceiling():
    # urllib.request.HTTPRedirectHandler carries its own max_redirections (10)
    # and max_repeats (4), applied to every redirect AFTER redirect_request()
    # runs. Left at their defaults, urllib's ceiling fires first at or above
    # 10 hops on a two-URL loop, raises HTTPError carrying the 3xx, and
    # fetch() would treat that as an ordinary response -- no refusal
    # recorded, indistinguishable from a site that genuinely answered 302.
    # That interaction lives in urllib's own bookkeeping rather than in
    # _Chain, so a loopback server is the only way to observe it -- a
    # loopback HTTP server is explicitly allowed for exactly this reason.
    server = http.server.HTTPServer(("127.0.0.1", 0), _LoopingRedirectHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        options = OPTIONS._replace(max_redirects=20, patterns=("127.0.0.1",))
        target = "http://127.0.0.1:%d/a" % port
        facts, _item = live.fetch(target, options)[0]
        followed = [hop for hop in facts.hops if hop.followed]
        assert len(followed) == 20  # the flag is honoured well past urllib's 10
        assert facts.hops[-1].followed is False
        assert facts.hops[-1].refused == "max-redirects"
    finally:
        server.shutdown()
        thread.join(timeout=5)
