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

"""Fetching one URL, which is the only thing in this package that uses a socket.

Kept behind one narrow function on purpose. `urllib` normalises what it sends
and cannot emit a malformed request, which active tests will eventually need --
duplicate headers, odd methods, a forged Origin. Swapping this out should be a
file, not surgery.
"""

import collections
import contextlib
import http.client
import http.cookiejar
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

from ..exchange import Exchange, host
from ..message import Request, Response
from . import outcome, scope

# Everything the fetcher needs, so this module never sees an argparse Namespace.
Options = collections.namedtuple(
    "Options",
    "method headers user_agent timeout insecure proxy no_redirect max_redirects patterns send_headers_over_http",
    defaults=(False,),
)


def classify(error):
    """Which observable kind of failure this is, or None if it is a response.

    Not "retryable" -- that is a prediction and this is a fact. A calling tool
    reads the kind and predicts for itself.
    """
    if isinstance(error, urllib.error.HTTPError):
        return None  # a 403 is a response, and its headers are worth analysing
    reason = getattr(error, "reason", None)
    if not isinstance(reason, BaseException):
        reason = error
    if isinstance(reason, socket.gaierror):
        return "dns"
    if isinstance(reason, ssl.SSLError):
        return "tls"
    if isinstance(reason, ConnectionRefusedError):
        return "refused"
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "timeout"
    # RemoteDisconnected subclasses this AND BadStatusLine, so it lands here.
    # A separate branch for it below would be unreachable.
    if isinstance(reason, ConnectionResetError):
        return "reset"
    if isinstance(reason, http.client.HTTPException):
        return "protocol"
    return "other"


class _Chain(urllib.request.HTTPRedirectHandler):
    """Remembers the redirects, and refuses the ones out of scope.

    A refusal is recorded rather than merely acted on: "the target tried to
    bounce us to login.example.net" is a fact worth keeping in an evidence
    file, and a guard that stops silently is a mystery.

    It also withholds `-H` headers from a hop that leaves https for http.
    urllib's redirect_request() copies every request header except
    Content-Length and Content-Type, and `scope` matches hostnames only, so
    without this `-H 'Authorization: ...'` would ride a server-chosen
    downgrade in cleartext. All of them, not a guessed subset: picking out
    the secret ones is guessing at secrets. Host changes are deliberately not
    covered -- the user declared which hosts a redirect may reach. Withheld
    stays withheld, because each redirect copies from the request before it.
    `withhold` holds urllib's capitalised names; `user_agent` is put back
    afterwards, because a `-H User-Agent` shares urllib's key with `-A`'s.

    `last` is the most recent request this chain built, so fetch() can record
    what was actually sent rather than what the options asked for.

    `jar` is the target's cookie jar. A seeded `-H Cookie` lives there, Secure
    on an https target, so a downgrade keeps it off the plaintext leg by a
    second route; the hop counts it all the same, or a tester's session would
    vanish with a stderr line for a verbatim Cookie and none for a seeded one.
    """

    def __init__(self, patterns, follow=True, limit=10, withhold=(), user_agent=None, jar=None):
        self.patterns = tuple(patterns)
        self.follow = follow
        self.limit = limit
        self.withhold = tuple(withhold)
        self.user_agent = user_agent
        self.jar = jar
        self.last = None
        self.hops = []
        # HTTPRedirectHandler carries its own ceilings -- max_redirections
        # (10) and max_repeats (4) -- and CPython calls redirect_request()
        # first, applies its own limits after. Left at their defaults,
        # self.limit only wins below 10; at or above it urllib's ceiling
        # fires first, raises HTTPError carrying the 3xx, and fetch() treats
        # that as an ordinary response -- no refusal recorded, indistinguishable
        # from a site that genuinely answered 302. Pinning both to our own
        # limit makes self.limit always fire first, so a refusal is always
        # the one that gets recorded.
        self.max_redirections = self.max_repeats = limit

    def _refuse(self, origin, code, newurl, why):
        # Returns None (implicit): urllib then surfaces the 3xx itself, which we
        # go on to analyse like any other response.
        self.hops.append(outcome.Hop(origin, code, newurl, False, why))

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        origin = req.full_url
        if not self.follow:
            return self._refuse(origin, code, newurl, "no-redirect")
        if len(self.hops) >= self.limit:
            return self._refuse(origin, code, newurl, "max-redirects")
        if not scope.allows(self.patterns, host(newurl)):
            return self._refuse(origin, code, newurl, "scope")
        new = _redirected(req, code, newurl)
        withheld = 0
        if _downgrades(origin, newurl):
            for name in self.withhold:
                if name in new.headers:
                    del new.headers[name]
                    withheld += 1
            if self.user_agent is not None:
                new.headers["User-agent"] = self.user_agent
            if self.jar is not None and _secure_only(self.jar, newurl):
                withheld += 1
        self.hops.append(outcome.Hop(origin, code, newurl, True, None, withheld))
        self.last = new
        return new


# Fetch's request-body-header names, dropped with the body when a redirect
# changes the method, plus Content-Length, which goes with any body.
_REQUEST_BODY_HEADERS = ("Content-type", "Content-encoding", "Content-language", "Content-location", "Content-length")


def redirect_method(method, code):
    """The method a browser sends after a `code` redirect of a `method` request.

    Fetch's HTTP-redirect fetch, as all three engines implement it -- Chromium
    ComputeMethodForRedirect() (net/url_request/redirect_info.cc), Firefox
    HttpBaseChannel::ShouldRewriteRedirectToGET(), WebKit shouldUseGet()
    (ResourceRequestBase.cpp): a 303 makes everything but HEAD a GET, a 301 or
    302 makes POST a GET, and anything else keeps its method, 307 and 308
    always. Not urllib's rule, which turns HEAD into GET and refuses to follow
    PUT or DELETE at all, or anything but GET and HEAD on a 307 or 308.
    """
    if code == 303 and method != "HEAD":
        return "GET"
    if code in (301, 302) and method == "POST":
        return "GET"
    return method


def _redirected(req, code, newurl):
    """The next request of the chain, built as a browser builds it.

    Replaces urllib's redirect_request() rather than adjusting what it
    returns, because urllib raises for the redirects it will not follow and
    a browser follows them. The method follows redirect_method(); the body
    and the request-body headers go only when the method changes, where
    urllib drops Content-Type and Content-Length on every redirect. Every
    other header is copied, as urllib does; withholding is the caller's.
    """
    method = req.get_method()
    new_method = redirect_method(method, code)
    changed = new_method != method
    newheaders = {k: v for k, v in req.headers.items() if not (changed and k.capitalize() in _REQUEST_BODY_HEADERS)}
    return urllib.request.Request(
        newurl.replace(" ", "%20"),  # as urllib's own redirect_request() does
        data=None if changed else req.data,
        headers=newheaders,
        origin_req_host=req.origin_req_host,
        unverifiable=True,
        method=new_method,
    )


def _secure_only(jar, url):
    """Whether `jar` holds cookies for `url` that only https would carry."""
    plain = urllib.request.Request(url)
    secure = urllib.request.Request(urllib.parse.urlunsplit(("https",) + tuple(urllib.parse.urlsplit(url)[1:])))
    jar.add_cookie_header(plain)
    jar.add_cookie_header(secure)
    return _cookie_pairs(secure.get_header("Cookie") or "") != _cookie_pairs(plain.get_header("Cookie") or "")


def _downgrades(origin, destination):
    """Whether a redirect leaves https for http."""
    return (
        urllib.parse.urlsplit(origin).scheme.lower() == "https"
        and urllib.parse.urlsplit(destination).scheme.lower() == "http"
    )


def new_jar():
    """An empty cookie jar for one target's chain.

    Not the stdlib's default policy: under `DefaultCookiePolicy()` a host-only
    cookie for example.com is also sent to www.example.com, which no browser
    does. `DomainStrictNonDomain` keeps it on its own host. The policy already
    refuses a Secure cookie over http; SameSite and the prefixes do not matter
    for a chain this tool drives itself.
    """
    policy = http.cookiejar.DefaultCookiePolicy(strict_ns_domain=http.cookiejar.DefaultCookiePolicy.DomainStrictNonDomain)
    return http.cookiejar.CookieJar(policy)


def cookie_header(headers):
    """The value of the last `-H` named Cookie, case-insensitively, or None.

    The last, because urllib's add_header() keeps only the last of a name and
    that is what was sent before the jar existed.
    """
    found = None
    for header in headers:
        name, _, value = header.partition(":")
        if name.strip().lower() == "cookie":
            found = value.strip()
    return found


def _cookie_pairs(header):
    """`name=value` pairs of a Cookie header, in order; a bare piece is (piece, None).

    Empty pieces (`a=1;;b=2`, a trailing `;`) are skipped rather than seeded as
    an empty-named cookie.
    """
    pairs = []
    for piece in header.split(";"):
        piece = piece.strip()
        if not piece:
            continue
        name, sep, value = piece.partition("=")
        pairs.append((name, value) if sep else (piece, None))
    return pairs


def seed_jar(target, header, secure=None):
    """A jar holding a user's Cookie header for `target`, or None if it cannot.

    Left alone, the stdlib makes `-H 'Cookie: ...'` switch the jar off --
    CookieJar.add_cookie_header() adds nothing when the request already has a
    Cookie header -- so a tester's pasted session would silently stop every
    Set-Cookie along the chain from being sent back. Instead each pair becomes
    a cookie: host-only for the target's host, path /, Secure when the target
    is https, version 0 so the stdlib emits it verbatim and in insertion
    order. A Set-Cookie of the same name then replaces it, in place, which is
    session rotation followed as a browser would.

    Pairs are kept and spelling is not: `a=1;b=2` goes out as `a=1; b=2`.
    The one input a jar cannot hold is a repeated name -- keyed by name, it
    keeps the last -- and sending a name twice is a real test technique, so
    that returns None and the caller sends the header as given instead.

    `secure=False` seeds without the Secure flag: `--send-headers-over-http`
    asks for the user's headers on a plaintext leg, Cookie included.
    """
    erhn = http.cookiejar.eff_request_host(urllib.request.Request(target))[1]
    if secure is None:
        secure = urllib.parse.urlsplit(target).scheme.lower() == "https"
    jar = new_jar()
    wanted = _cookie_pairs(header)
    for name, value in wanted:
        jar.set_cookie(
            http.cookiejar.Cookie(
                0, name, value, None, False, erhn, False, False, "/", False, secure, None, True, None, None, {}
            )
        )
    probe = urllib.request.Request(target)
    jar.add_cookie_header(probe)
    if _cookie_pairs(probe.get_header("Cookie") or "") != wanted:
        return None
    return jar


def build_opener(options, jar=None):
    """An opener honouring the request options, and the chain it will fill.

    `jar`, when given, is the cookie jar for this one target's chain.
    """
    if options.send_headers_over_http:
        withhold = ()
    else:
        withhold = tuple(header.partition(":")[0].strip().capitalize() for header in options.headers)
    chain = _Chain(
        options.patterns,
        follow=not options.no_redirect,
        limit=options.max_redirects,
        withhold=withhold,
        user_agent=options.user_agent,
        jar=jar,
    )
    handlers = [chain]
    if jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(jar))
    if options.insecure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=context))
    if options.proxy:
        handlers.append(urllib.request.ProxyHandler({"http": options.proxy, "https": options.proxy}))
    return urllib.request.build_opener(*handlers), chain


def raw_head(response):
    """The response head as text, in the shape parse_raw_headers() accepts.

    Rebuilt from the pairs rather than taken from the wire, because urllib does
    not keep the original bytes. Duplicates survive, which is the part that
    matters.
    """
    version = getattr(response, "version", 11)
    status = getattr(response, "status", None) or response.code
    line = "HTTP/%s %s %s\r\n" % (
        "1.1" if version == 11 else "1.0",
        status,
        getattr(response, "reason", "") or "",
    )
    return line + "".join("%s: %s\r\n" % pair for pair in response.headers.items())


def request_headers(url, options, sent=None):
    """The header pairs the CLI genuinely knows it sent, in send order.

    Host first (the authority implied by the URL, matching what urllib itself
    sends), then User-Agent, then whatever `-H` added. Nothing invented: no
    Accept-Encoding, no Connection: close -- see raw_request()'s docstring for
    why those two are genuinely absent from what this package can honestly
    claim was sent. Names keep the caller's casing rather than urllib's:
    Request.add_header() runs key.capitalize() before anything reaches the
    wire, so "User-Agent" goes out as "User-agent" -- harmless, since header
    names are case-insensitive per RFC 9110 §5.1, and left uncorrected on
    purpose so this field stays faithful to what was configured.

    `sent` is the urllib Request that actually went out last. An `-H` header
    it no longer carries -- withheld on a downgrade -- is left out, so the
    record never claims a credential was sent when it was not. With no
    `sent`, every `-H` header is listed, as before. The cookie jar's Cookie
    header comes last when the jar added one: it was sent, so the record and
    the raw request carry it. A Cookie sent verbatim from `-H` lives in the
    ordinary headers instead and is covered by the `-H` loop, never doubled.
    """
    # With `sent`, the one User-Agent on the wire: a -H User-Agent overrides
    # -A under urllib's single key, and a downgrade puts -A back.
    agent = options.user_agent if sent is None else sent.get_header("User-agent", options.user_agent)
    pairs = [
        ("Host", urllib.parse.urlsplit(url).netloc),
        ("User-Agent", agent),
    ]
    for header in options.headers:
        name, _, value = header.partition(":")
        name = name.strip()
        if sent is not None and name.lower() == "user-agent":
            continue  # already listed, with the value actually sent
        # `headers`, not has_header(): the latter also searches the
        # unredirected headers, where the jar's Cookie lives.
        if sent is not None and name.capitalize() not in sent.headers:
            continue
        pairs.append((name, value.strip()))
    if sent is not None and "Cookie" in sent.unredirected_hdrs:
        pairs.append(("Cookie", sent.unredirected_hdrs["Cookie"]))
    return tuple(pairs)


def raw_request(url, options, sent=None):
    """The request head as text, near enough for the round trip."""
    parts = urllib.parse.urlsplit(url)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    method = options.method if sent is None else sent.get_method()
    lines = ["%s %s HTTP/1.1" % (method, path)]
    lines.extend("%s: %s" % pair for pair in request_headers(url, options, sent))
    return "\r\n".join(lines) + "\r\n\r\n"


def fetch(target, options, opener=None, chain=None):
    """The run facts and analysed exchange for one target, or one failure.

    Always an iterable of one `(facts, exchange)` pair -- because every file
    format this seam will grow is a multi-exchange container and two shapes
    would have to be unified badly -- except that on failure there is no
    exchange to pair, so the second element is None: `(Failure, None)`. Either
    way a caller writes `for facts, item in source(target, options):` and
    tests `isinstance(facts, outcome.Failure)` to tell the two apart, never
    needing to know which shape it is looking at before unpacking it.
    """
    # One jar per target, built here with the opener, so targets never share
    # one. An injected opener brings no jar and every -H goes as given.
    seeded = verbatim = False
    if opener is None:
        cookie = cookie_header(options.headers)
        if cookie is None:
            jar = new_jar()
        else:
            jar = seed_jar(target, cookie, secure=False if options.send_headers_over_http else None)
            seeded = jar is not None
            verbatim = jar is None
        opener, chain = build_opener(options, jar=jar)

    request = urllib.request.Request(target, method=options.method)
    request.add_header("User-Agent", options.user_agent)
    for header in options.headers:
        name, _, value = header.partition(":")
        if seeded and name.strip().lower() == "cookie":
            continue  # it is in the jar, which sends it
        request.add_header(name.strip(), value.strip())

    try:
        response = opener.open(request, timeout=options.timeout)
    except urllib.error.HTTPError as error:
        response = error  # a 3xx we would not follow, or any 4xx/5xx
    except Exception as error:  # a pentest target fails in many ways
        failure = outcome.Failure(target, classify(error) or "other", str(error))
        return ((failure, None),)

    # What went out last: the chain's newest redirect, or the first request.
    # Its method, not options.method, is the one the record names: a
    # redirect may have changed it, as a browser's would.
    sent = chain.last if chain is not None and chain.last is not None else request
    method = sent.get_method()

    if method != "HEAD":
        # Drained, not kept; nothing here reads a body. Any failure while
        # draining is ignored -- the headers are what we came for and we
        # already have them.
        with contextlib.suppress(Exception):
            response.read(4096)
    response.close()

    url = getattr(response, "url", None) or target
    status = getattr(response, "status", None) or getattr(response, "code", None)
    reason = getattr(response, "reason", "") or ""

    # live.py never captures wire bytes: urllib does not expose them, and
    # raw_head()/raw_request() rebuild an approximation from what was parsed
    # (see their own docstrings). The rebuild demonstrably differs from what
    # crossed the wire -- the real request carries `Accept-Encoding: identity`
    # (http.client.HTTPConnection.putrequest) and `Connection: close`
    # (urllib.request.AbstractHTTPHandler.do_open), and raw_request() emits
    # neither. So the label is "reconstructed", never "capture".
    #
    # Built unconditionally. `--raw` decides whether a WRITER emits these, not
    # whether the run records them: see writers.write()'s `blobs` argument. A
    # flag named for an output cannot be allowed to decide what the document
    # knows, or a writer can no longer derive anything from bytes it does not
    # itself emit -- which is exactly what the SARIF header projection does.
    raw_response_text = raw_head(response)
    raw_request_text = raw_request(url, options, sent)

    # Headers reach the analyser from response.headers.items() always,
    # --raw or not -- the reassembled text in raw_response_text is attached
    # as evidence, via `raw`, and is never re-parsed to build the headers
    # analyze() sees. Re-parsing it would let --raw change the analysis
    # itself: Response.from_bytes() has its own obs-fold handling, which
    # does not necessarily agree with email.message.Message's, and a flag
    # that controls evidence must not also control what gets analysed.
    response_message = Response.from_parts(
        status=status,
        reason=reason,
        headers=list(response.headers.items()),
        raw=raw_response_text,
        fidelity="reconstructed",
    )
    # Same discipline on the request side, which used to be asymmetric: method
    # and headers came from Request.from_bytes(raw_request_text, ...) only
    # when --raw parsed them out of the reassembled text, leaving method=None
    # and headers=() the rest of the time. Built from options and url always,
    # --raw or not, so a flag that only controls evidence cannot also decide
    # what the request object says was sent.
    request_message = Request.from_parts(
        url=url,
        method=method,
        headers=request_headers(url, options, sent),
        raw=raw_request_text,
        fidelity="reconstructed",
    )

    facts = outcome.Run(
        kind="live",
        target=target,
        url=url,
        status=status,
        reason=reason,
        hops=tuple(chain.hops) if chain is not None else (),
        method=method,
        cookie_verbatim=verbatim,
    )
    return ((facts, Exchange(request_message, response_message)),)
