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

import contextlib
import email.message
import http.client
import http.server
import io
import pathlib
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


LOOPBACK_PEM = pathlib.Path(__file__).parent / "loopback.pem"


@contextlib.contextmanager
def _serve(routes, tls=False):
    """A loopback server answering `routes` and recording what it received.

    `routes` maps a path to `(status, [(name, value), ...])`; an unknown path
    gets 404. Yields an object with `.url` (scheme://127.0.0.1:PORT, no
    trailing slash), `.received`, a list of `(path, {lower-name: value})`
    in arrival order, and `.methods`, the `(method, path)` of each request. A recording server is the only way to assert that a
    header was NOT sent. `tests/loopback.pem` is a self-signed certificate
    for 127.0.0.1; clients fetch with `insecure=True`, so its expiry never
    matters.
    """
    received = []
    methods = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            methods.append((self.command, self.path))
            received.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
            status, pairs = routes.get(self.path, (404, []))
            self.send_response(status)
            for name, value in pairs:
                self.send_header(name, value)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_PUT = do_DELETE = do_HEAD = do_OPTIONS = do_GET

        def log_message(self, *args, **kwargs):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(LOOPBACK_PEM))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    # A short poll, because shutdown() waits out one poll interval per server.
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()

    class Served:
        pass

    served = Served()
    served.url = "%s://127.0.0.1:%d" % ("https" if tls else "http", server.server_address[1])
    served.received = received
    served.methods = methods
    try:
        yield served
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


LOOPBACK = OPTIONS._replace(insecure=True, patterns=("127.0.0.1",))
SECRETS = ["Authorization: Bearer s3cret", "X-Api-Key: k"]


def _downgrade(options):
    with _serve({"/x": (200, [])}) as plain, _serve({"/": (302, [("Location", plain.url + "/x")])}, tls=True) as tls:
        facts, item = live.fetch(tls.url + "/", options)[0]
    return facts, item, plain.received[-1][1]


def test_a_redirect_to_plaintext_withholds_every_extra_header():
    # This is the leak reproduced: before the guard, both arrive in cleartext.
    facts, item, got = _downgrade(LOOPBACK._replace(headers=SECRETS))
    assert "authorization" not in got
    assert "x-api-key" not in got
    assert got["user-agent"] == "test-agent"
    assert facts.hops[-1].withheld == 2
    names = {name.lower() for name, _ in item.request.headers}
    assert "authorization" not in names  # the record does not lie
    assert "x-api-key" not in names


def test_send_headers_over_http_restores_the_old_behaviour():
    options = LOOPBACK._replace(headers=SECRETS, send_headers_over_http=True)
    facts, item, got = _downgrade(options)
    assert got["authorization"] == "Bearer s3cret"
    assert facts.hops[-1].withheld == 0
    assert ("Authorization", "Bearer s3cret") in item.request.headers


def _secret_request(url, user_agent="test-agent"):
    request = urllib.request.Request(url)
    request.add_header("User-Agent", user_agent)
    request.add_header("Authorization", "Bearer s3cret")
    return request


def _redirect(chain, request, newurl):
    return chain.redirect_request(request, None, 302, "Found", email.message.Message(), newurl)


def test_an_https_to_https_redirect_keeps_the_headers():
    chain = live._Chain(("example.com", "*.example.com"), withhold=("Authorization",), user_agent="test-agent")
    new = _redirect(chain, _secret_request("https://example.com/"), "https://www.example.com/")
    assert new.get_header("Authorization") == "Bearer s3cret"
    assert chain.hops[-1].withheld == 0
    assert chain.last is new


def test_withheld_headers_stay_withheld_and_an_http_target_keeps_its_own():
    chain = live._Chain(("example.com",), withhold=("Authorization",), user_agent="test-agent")
    kept = _redirect(chain, _secret_request("http://example.com/"), "http://example.com/a")
    assert kept.get_header("Authorization") == "Bearer s3cret"
    assert chain.hops[-1].withheld == 0
    dropped = _redirect(chain, _secret_request("https://example.com/"), "http://example.com/b")
    assert not dropped.has_header("Authorization")
    assert chain.hops[-1].withheld == 1
    again = _redirect(chain, dropped, "https://example.com/c")
    assert not again.has_header("Authorization")
    assert chain.hops[-1].withheld == 0


def test_a_downgrade_restores_the_configured_user_agent():
    chain = live._Chain(("example.com",), withhold=("User-agent",), user_agent="cfg")
    new = _redirect(chain, _secret_request("https://example.com/", user_agent="from-H"), "http://example.com/")
    assert new.get_header("User-agent") == "cfg"


def test_the_request_record_matches_what_the_server_received():
    routes = {"/a": (302, [("Location", "/b")]), "/b": (200, [])}
    with _serve(routes) as served:
        _facts, item = live.fetch(served.url + "/a", LOOPBACK._replace(headers=["X-Test: yes"]))[0]
    path, got = served.received[-1]
    assert path == "/b"
    record = {name.lower(): value for name, value in item.request.headers}
    unclaimed = {"accept-encoding", "connection"}  # see raw_request()'s docstring
    assert record == {name: value for name, value in got.items() if name not in unclaimed}


SET_AND_REDIRECT = {
    "/a": (302, [("Set-Cookie", "s=1; Path=/"), ("Location", "/b")]),
    "/b": (200, []),
}


def _received(served, path):
    return [got for seen, got in served.received if seen == path][-1]


def test_a_cookie_set_on_a_redirect_is_sent_on_the_next_hop():
    with _serve(SET_AND_REDIRECT) as served:
        live.fetch(served.url + "/a", LOOPBACK)
    assert _received(served, "/b")["cookie"] == "s=1"


def test_a_seeded_cookie_is_replaced_by_a_set_cookie_of_its_name():
    with _serve(SET_AND_REDIRECT) as served:
        live.fetch(served.url + "/a", LOOPBACK._replace(headers=["Cookie: s=old; k=v"]))
    assert _received(served, "/a")["cookie"] == "s=old; k=v"
    assert _received(served, "/b")["cookie"] == "s=1; k=v"  # replaced in place


def _rendered(jar, url="https://example.com/"):
    request = urllib.request.Request(url)
    jar.add_cookie_header(request)
    return request.get_header("Cookie")


@pytest.mark.parametrize("header", ["a=1", 'x="q,1"; s=2', "%41=b=c", "nameless", "a=1; nameless; b=2", "a="])
def test_the_seeded_jar_sends_every_pair_as_given(header):
    assert _rendered(live.seed_jar("https://example.com/", header)) == header


def test_respelling_alone_keeps_the_jar():
    assert _rendered(live.seed_jar("https://example.com/", "a=1;b=2")) == "a=1; b=2"


@pytest.mark.parametrize("header,sent", [("a=1;;b=2", "a=1; b=2"), ("a=1;", "a=1"), ("", None)])
def test_empty_cookie_pieces_are_skipped(header, sent):
    jar = live.seed_jar("https://example.com/", header)
    assert jar is not None
    assert _rendered(jar) == sent


def test_a_repeated_cookie_name_is_sent_verbatim():
    assert live.seed_jar("https://example.com/", "a=1; a=2") is None
    with _serve(SET_AND_REDIRECT) as served:
        facts, _item = live.fetch(served.url + "/a", LOOPBACK._replace(headers=["Cookie: a=1; a=2"]))[0]
    assert _received(served, "/a")["cookie"] == "a=1; a=2"
    assert _received(served, "/b")["cookie"] == "a=1; a=2"  # no jar: s=1 is not sent back
    assert facts.cookie_verbatim is True


def test_an_ordinary_fetch_is_not_marked_verbatim():
    with _serve({"/": (200, [])}) as served:
        facts, _item = live.fetch(served.url + "/", LOOPBACK._replace(headers=["Cookie: a=1"]))[0]
    assert facts.cookie_verbatim is False


def test_a_seeded_cookie_is_host_only_and_secure_on_https():
    jar = live.seed_jar("https://example.com/", "a=1")
    assert _rendered(jar) == "a=1"
    assert _rendered(jar, "https://www.example.com/") is None
    assert _rendered(jar, "http://example.com/") is None


class _SetCookieResponse:
    def __init__(self, value):
        self._headers = email.message.Message()
        self._headers["Set-Cookie"] = value

    def info(self):
        return self._headers


def test_a_host_only_set_cookie_is_not_sent_to_a_subdomain():
    # The stdlib's default policy sends this cookie to www.example.com, which
    # no browser does; DomainStrictNonDomain is what stops it.
    jar = live.new_jar()
    jar.extract_cookies(_SetCookieResponse("a=1; Path=/"), urllib.request.Request("http://example.com/"))
    assert _rendered(jar, "http://example.com/") == "a=1"
    assert _rendered(jar, "http://www.example.com/") is None


def test_a_lowercase_cookie_header_seeds_the_jar():
    assert live.cookie_header(["X: y", "cookie: a=1"]) == "a=1"
    assert live.cookie_header(["Cookie: a=1", "COOKIE: b=2"]) == "b=2"  # the last, as urllib sends
    assert live.cookie_header(["X: y"]) is None


def test_two_targets_do_not_share_a_jar():
    routes = {"/set": (200, [("Set-Cookie", "a=1; Path=/")]), "/echo": (200, [])}
    with _serve(routes) as served:
        live.fetch(served.url + "/set", LOOPBACK)
        live.fetch(served.url + "/echo", LOOPBACK)
    assert "cookie" not in _received(served, "/echo")


def test_the_request_record_carries_the_jars_cookie():
    with _serve(SET_AND_REDIRECT) as served:
        _facts, item = live.fetch(served.url + "/a", LOOPBACK._replace(headers=["Cookie: k=v"]))[0]
    record = dict(item.request.headers)
    assert record["Cookie"] == "k=v; s=1"
    assert record["Cookie"] == _received(served, "/b")["cookie"]
    assert [name for name, _ in item.request.headers].count("Cookie") == 1


def test_the_record_lists_the_user_agent_actually_sent():
    # One User-Agent, the one on the wire: -H overrides -A on a direct
    # request, and a downgrade puts -A back.
    with _serve({"/": (200, [])}) as served:
        _facts, item = live.fetch(served.url + "/", LOOPBACK._replace(headers=["User-Agent: x"]))[0]
    assert [pair for pair in item.request.headers if pair[0].lower() == "user-agent"] == [("User-Agent", "x")]
    assert served.received[-1][1]["user-agent"] == "x"
    _facts, item, got = _downgrade(LOOPBACK._replace(headers=["User-Agent: x"]))
    assert [pair for pair in item.request.headers if pair[0].lower() == "user-agent"] == [("User-Agent", "test-agent")]
    assert got["user-agent"] == "test-agent"


def test_a_seeded_cookie_kept_off_a_downgrade_is_counted():
    # The jar's Secure flag keeps it off the plaintext leg, as a verbatim
    # Cookie is withheld -- and the hop must say so either way.
    facts, item, got = _downgrade(LOOPBACK._replace(headers=["Cookie: sid=1", "Authorization: Bearer s3cret"]))
    assert "cookie" not in got
    assert facts.hops[-1].withheld == 2
    assert "Cookie" not in dict(item.request.headers)


def test_a_seeded_cookie_on_an_http_target_is_not_counted():
    chain = live._Chain(("example.com",), withhold=(), user_agent="ua", jar=live.seed_jar("http://example.com/", "sid=1"))
    _redirect(chain, _secret_request("http://example.com/"), "http://example.com/b")
    assert chain.hops[-1].withheld == 0


def test_send_headers_over_http_also_sends_a_seeded_cookie():
    facts, _item, got = _downgrade(LOOPBACK._replace(headers=["Cookie: sid=1"], send_headers_over_http=True))
    assert got["cookie"] == "sid=1"
    assert facts.hops[-1].withheld == 0


# Fetch's HTTP-redirect fetch, as all three engines implement it: Chromium
# ComputeMethodForRedirect(), Firefox ShouldRewriteRedirectToGET(), WebKit
# shouldUseGet(). Not urllib's rule, which turns HEAD into GET and refuses
# PUT/DELETE on 301-303 and anything but GET/HEAD on 307/308.
BROWSER_REDIRECTS = [
    ("GET", 302, "GET"),
    ("POST", 301, "GET"),
    ("POST", 302, "GET"),
    ("PUT", 302, "PUT"),
    ("DELETE", 301, "DELETE"),
    ("HEAD", 302, "HEAD"),
    ("POST", 303, "GET"),
    ("PUT", 303, "GET"),
    ("HEAD", 303, "HEAD"),
    ("POST", 307, "POST"),
    ("PUT", 308, "PUT"),
    ("HEAD", 307, "HEAD"),
    ("OPTIONS", 308, "OPTIONS"),
]


@pytest.mark.parametrize("method,code,expected", BROWSER_REDIRECTS)
def test_a_redirect_changes_the_method_as_a_browser_does(method, code, expected):
    routes = {"/a": (code, [("Location", "/b")]), "/b": (200, [])}
    with _serve(routes) as served:
        facts, item = live.fetch(served.url + "/a", LOOPBACK._replace(method=method))[0]
    assert served.methods == [(method, "/a"), (expected, "/b")]
    assert facts.status == 200
    assert facts.method == expected  # the record names what went out last
    assert item.request.method == expected
    assert item.request.raw.startswith("%s /b HTTP/1.1" % expected)


@pytest.mark.parametrize("code,kept", [(302, False), (303, False), (307, True), (308, True)])
def test_request_body_headers_go_only_when_the_method_changes(code, kept):
    routes = {"/a": (code, [("Location", "/b")]), "/b": (200, [])}
    body_headers = ["Content-Type: text/plain", "Content-Language: en", "Content-Encoding: gzip", "Content-Location: /x"]
    options = LOOPBACK._replace(method="POST", headers=body_headers + ["X-Test: yes"])
    with _serve(routes) as served:
        _facts, item = live.fetch(served.url + "/a", options)[0]
    path, got = served.received[-1]
    assert path == "/b"
    for name in ("content-type", "content-language", "content-encoding", "content-location"):
        assert (name in got) is kept
    assert got["x-test"] == "yes"
    record = {name.lower() for name, _ in item.request.headers}
    assert ("content-type" in record) is kept
