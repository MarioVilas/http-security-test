# http-security-test

An HTTP security header analyser that reads header values the way browsers do,
and a command-line tool, `hst`, built on top of it.

Most header checkers test whether a header is *present*, or search its value
for a risky substring. This one parses each value the way a browser does and
reports what the configuration actually allows. A substring match is how a
correct `default-src 'self'` ends up flagged as unsafe, and avoiding that kind
of mistake is the main design goal: **a false positive on a correct
configuration is the worst thing this tool can produce.**

```sh
hst scan https://example.com
hst scan -oA evidence example.com        # terminal report plus text, json and sarif files
hst scan -j example.com | jq .           # machine-readable output on stdout
hst explain csp-unsafe-inline            # what a finding code means
```

## What it checks

119 finding codes across 38 headers, each with a fixed severity:

- **Content-Security-Policy**, parsed into directives and source lists rather
  than matched as text. A response can carry several policies, and browsers
  enforce all of them together. That includes several policies folded into one
  header line with commas, which most other checkers read as a single policy.
  `hst` reports a weakness only if *no* policy blocks it. It knows the
  `nonce` + `'unsafe-inline'` fallback pattern and how `'strict-dynamic'`
  changes what a policy allows.
- **Strict-Transport-Security**, including an optional check against the HSTS
  preload list.
- **Cross-origin isolation and CORS**: COOP, COEP, CORP and the
  `Access-Control-*` headers.
- **Permissions-Policy** and the older Feature-Policy.
- **Set-Cookie**: `Secure`, `HttpOnly`, `SameSite`, the `__Host-` and
  `__Secure-` name prefixes, and a severity that rises when a cookie looks
  like a session cookie.
- **Reporting**: `Reporting-Endpoints` and `Report-To`, plus whether every
  reporting group a policy names is actually defined somewhere.
- `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`,
  `Clear-Site-Data`, `Integrity-Policy`, and the obsolete headers (HPKP,
  Expect-CT, `X-XSS-Protection` and others) that are best removed.

Browser support claims behind the checks are verified against MDN's
browser-compat-data and the Chromium, Firefox and WebKit source code.
Thresholds are measured against OWASP's 250,000-domain header corpus.

### Severity

The ratings use SARIF's three levels:

| level     | meaning                                                                                                                |
| --------- | ---------------------------------------------------------------------------------------------------------------------- |
| `error`   | the header does not give the protection its presence implies: browsers ignore it, or it permits what it exists to stop |
| `warning` | it protects, but a hardening directive is missing                                                                      |
| `note`    | a fact worth knowing, with no defect in protection                                                                     |

A rating is a published default, not a verdict about your site. Every finding
also carries a stable code and structured data, so you can remap or ignore the
ratings.

## Installation

Python 3.9 or later. The tool and the library depend only on the standard
library.

```sh
pip install http-security-test
```

If you only want the `hst` command, [pipx](https://pipx.pypa.io/) installs it
into an environment of its own:

```sh
pipx install http-security-test
```

To check `preload` claims against the HSTS preload list browsers ship, install
the optional extra:

```sh
pip install "http-security-test[preload]"
```

To install the latest unreleased code instead:

```sh
pip install git+https://github.com/MarioVilas/http-security-test
```

Both `hst` and `http-security-test` are installed as commands. They are the
same program.

## Command line

### Scanning

```sh
hst scan https://example.com https://example.org
cat targets.txt | hst scan -             # read targets from stdin
hst scan -H 'Authorization: Bearer …' -k --proxy http://127.0.0.1:8080 https://app.internal
```

A bare host such as `example.com` is fetched over HTTPS. Redirects are
followed within a scope that defaults to each target's host and its
subdomains. The scope is printed to stderr before the first request, so you
can see where the scan is allowed to go. Widen it with `--scope` (repeatable;
quote the wildcards):

```sh
hst scan --scope example.com --scope '*.cdn.example.net' https://example.com
hst scan -n https://example.com          # analyse the first response; do not follow redirects
```

### Output

`hst` follows nmap's output model: the terminal always shows the run, and
files are written alongside it.

| option           | effect                                                                                 |
| ---------------- | -------------------------------------------------------------------------------------- |
| `-o FORMAT:PATH` | write one file; the format can be omitted when the file extension names it. Repeatable |
| `-oA PREFIX`     | write every format as `PREFIX.txt`, `PREFIX.json`, `PREFIX.sarif`                      |
| `-j`             | shorthand for `-o json:-` (JSON on stdout)                                             |
| `-q` / `-c`      | findings only / show each finding's code and data                                      |
| `--min-level`    | hide lower findings **on the terminal only**; files stay complete                      |
| `--raw`          | include the raw request and response heads (base64) in output files                    |
| `--messages`     | include each finding's `message` in JSON output; text and SARIF always carry it        |

The formats are `text`, `json` and `sarif` (SARIF 2.1.0, ready for GitHub code
scanning and other SARIF viewers).

> **Output files can contain credentials.** This is a testing tool and it
> never redacts. A raw response head usually includes a session cookie, and a
> raw request includes any `Authorization` header you passed with `-H`. SARIF
> output includes request and response headers even without `--raw`. Check
> output files before you attach them to a ticket.

### Exit codes

| code | meaning                                                 |
| ---- | ------------------------------------------------------- |
| 0    | ran to completion                                       |
| 1    | a finding reached the `--fail-on` level                 |
| 2    | usage error                                             |
| 3    | a target could not be reached (takes precedence over 1) |

By default, findings never cause a nonzero exit, so a shell loop running with
`set -e` does not stop because a site lacks a CSP. To fail a CI job on
findings, pass `--fail-on`:

```sh
hst scan --fail-on error https://staging.example.com
```

### Explaining a finding

```console
$ hst explain csp-unsafe-inline
csp-unsafe-inline                  error     Content-Security-Policy
present but allows unsafe-inline in {directives}, defeating most of the cross-site scripting protection a policy provides

consequences: xss -- Cross-site scripting
              Script an attacker controls could run in this origin, with the same access to cookies, storage and the DOM as the site's own code. Whether an injection point exists is not determined here.
  https://developer.mozilla.org/docs/Web/HTTP/Reference/Headers/Content-Security-Policy
  https://capec.mitre.org/data/definitions/63.html
  https://cwe.mitre.org/data/definitions/79.html
```

`hst explain` with no arguments lists every code.

## As a library

The analyser never makes a network request. Every network call is in the
`hst` tool, and `import http_security_test` does not import that code. You can
embed the analyser in a Burp extension, a proxy add-on, a CI job or a notebook
and give it the responses you already have.

```python
from http_security_test import Exchange, Request, Response, analyze, describe, level_of, report

response = Response.from_parts(
    status=200,
    headers=[
        ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'"),
        ("X-Frame-Options", "ALLOW-FROM https://a.example"),
    ],
)
exchange = Exchange(Request.from_parts(url="https://example.com/"), response)

for finding in analyze(exchange):
    print(level_of(finding), finding.code, "-", describe(finding))
# error csp-unsafe-inline - present but allows unsafe-inline in script-src, defeating most ...
# error xfo-allow-from - present but uses ALLOW-FROM, which no current browser supports; ...
# ...

document = report(exchange)   # the whole analysis as plain data, ready for json.dumps()
```

`Response.from_bytes()` parses a raw response head from the bytes received.
Pass headers as `(name, value)` pairs, never as a dict. A dict loses
repeated headers, and repeated headers change the result: two
`Content-Security-Policy` headers are two policies that browsers enforce
together.

### Adaptors for HTTP libraries

`http_security_test.adaptors` converts response objects from common HTTP
libraries into a `(Request, Response)` pair. It has to be imported explicitly,
and it does not import any of the libraries it supports.

```python
import requests
from http_security_test import Exchange, report
from http_security_test.adaptors import from_requests

request, response = from_requests(requests.get("https://example.com"))
document = report(Exchange(request, response))
```

Supported: `requests`, `niquests`, `httpx`, `aiohttp`, `urllib3`,
`http.client`, `tornado`, `curl_cffi`, `pycurl`, `geventhttpclient`,
`mitmproxy`, `scapy`, `werkzeug` and `starlette`. The `requests` adaptor reads
`response.raw.headers` rather than `response.headers`, because `requests`
joins repeated headers with commas and, for `Set-Cookie`, the result cannot be
split back reliably.

### What a finding is

A finding is `(header, code, data, level)`. It contains no text. The wording
is kept in a separate catalog, and `describe()` renders a finding as a
sentence on request, so you can use your own wording or none. `data` holds
the details (which directives, which cookie) and is the stable contract.
`report()` also returns an **inventory** of what the response carried
(security headers present and missing, deprecated headers, cookies, caching
headers and informational headers), which is recorded whether or not any
finding was raised about them.

## Status

Version 0.1.0 is not yet on PyPI. The analyser and the `scan` and `explain`
commands work and are covered by tests. The following are reserved in the
command-line interface and documented, but not implemented yet:

- reading saved traffic instead of fetching it (a `read` command for Burp XML,
  HAR and similar files)
- active probes, such as sending a forged `Origin` to detect CORS reflection
  (`--probe`)
- analysing every hop of a redirect chain (`--all-hops`)
- `ndjson` output, and a few smaller options

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
