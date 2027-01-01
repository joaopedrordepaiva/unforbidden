# unforbidden

A 403/401 access-control **bypass scanner**. It combines the workflow of the
original [403bypasser](https://github.com/yunemse48/403bypasser) with the full
set of checks performed by [nomore403](https://github.com/devploit/nomore403),
all driven by editable wordlists in [`payloads/`](payloads).

> ⚠️ **Authorized testing only.** Use this only against systems you own or have
> explicit, written permission to test.

## Install

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# Scan a single URL (the path in the URL is the target path)
python3 unforbidden.py -u https://example.com/admin

# Pick a scan profile and cap the request rate
python3 unforbidden.py -u https://example.com/admin -s aggressive -r 20

# Only path-manipulation checks, through Burp, with more threads
python3 unforbidden.py -u https://example.com/admin -s path -x http://127.0.0.1:8080 -t 30

# Save only 200/301 responses and export a cURL command for each
python3 unforbidden.py -u https://example.com/admin --save-status 200,301 --curl-file hits.sh

# Load a raw Burp Suite request file (sets URL, method, headers and body automatically)
python3 unforbidden.py --burp-file req.txt

# POST endpoint with a JSON body and a specific method
python3 unforbidden.py -u https://api.example.com/admin/users \
  -m POST --data '{"role":"admin"}' -H 'Content-Type: application/json'

# Append required query params (CSRF token, API key, …) to every generated URL
python3 unforbidden.py -u https://example.com/admin --params '_csrf=TOKEN&debug=1'
```

### Scan profiles (`-s/--scan`)

| Profile | Techniques run |
|---------|----------------|
| `fast` | verbs, verbs-case, method-override, simpleheaders, url-override, endpaths, path-case, path-encode, path-version |
| `normal` *(default)* | everything except User-Agent fuzzing |
| `aggressive` | everything, including User-Agent fuzzing |
| `path` | midpaths, endpaths, unicode, path-case, path-encode, path-version |
| `header` | headers, simpleheaders, url-override, method-override, host-override |

### Single-technique mode (`-T/--technique`)

Run exactly one bypass category — or combine a handful — instead of a full profile.
`-T` is repeatable and overrides `-s` entirely.

```bash
# Only IP-trust header fuzzing
python3 unforbidden.py -u https://target.com/admin -T headers

# Only path-encoding variants
python3 unforbidden.py -u https://target.com/admin -T path-encode

# Headers + host-override together (but nothing else)
python3 unforbidden.py -u https://target.com/admin -T headers -T host-override

# User-agent sweep without enabling the full aggressive profile
python3 unforbidden.py -u https://target.com/admin -T useragents
```

Available category names:

| Category | What it tests |
|----------|---------------|
| `verbs` | Every HTTP/WebDAV method |
| `verbs-case` | Case-mutated methods (`gEt`, `pOsT`, …) |
| `method-override` | Query-string method override (`?_method=PUT`, …) |
| `headers` | IP-trust / forwarding headers × IP wordlist |
| `simpleheaders` | Single injected headers (`X-Original-URL`, port override, …) |
| `url-override` | URL-rewrite headers pointing at the target path |
| `host-override` | Replace `Host` with internal/localhost values |
| `midpaths` | Traversal tokens inserted before the final path segment |
| `endpaths` | Suffix/extension/query payloads appended to the path |
| `unicode` | Unicode / overlong-UTF-8 / `%uXXXX` separator encodings |
| `path-case` | Case-mutated path |
| `path-encode` | URL-encoding variants of the final path segment |
| `path-version` | Substitute API version tokens (`/v3/` → `/v0/`…`/v6/`) |
| `param-inject` | Append privilege-escalation query parameters |
| `useragents` | User-Agent fuzzing from `payloads/useragents` |

### Options

**Target**

| Flag | Meaning |
|------|---------|
| `-u, --url` / `-U, --urllist` | Single URL / file of URLs |
| `-d, --dir` / `-D, --dirlist` | Path to test / file of paths |

**Scan control**

| Flag | Meaning |
|------|---------|
| `-s, --scan` | Scan profile (see table above) |
| `-T, --technique` | Run only the named category; repeatable, overrides `-s` (see table above) |
| `-t, --threads` | Concurrent threads (default 15) |
| `-r, --rate` | Max requests/second across all threads (0 = unlimited) |
| `--timeout` | Per-request timeout seconds (default 10) |

**Request**

| Flag | Meaning |
|------|---------|
| `-H, --header` | Extra header `'Name: value'` (repeatable) |
| `-m, --method` | HTTP method for the baseline and all bypass requests (default `GET`; overridden by `--burp-file`) |
| `--data TEXT` | Request body sent with every request, e.g. `'key=val'` or `'{"json":true}'` |
| `--data-file FILE` | File whose contents are used as the request body (overrides `--data`) |
| `--params TEXT` | Extra query parameters appended to every generated URL, e.g. `'token=abc&debug=1'` |
| `--burp-file FILE` | Raw Burp Suite HTTP request file; sets URL, method, headers and body. CLI flags take precedence over values from the file. |
| `--burp-scheme` | URL scheme to use when constructing the URL from `--burp-file`: `http` or `https` (default `https`) |
| `-x, --proxy` | Proxy URL (e.g. Burp at `http://127.0.0.1:8080`) |
| `-A, --user-agent` | Default User-Agent |
| `--user-agents` | Also fuzz the User-Agent from `payloads/useragents` |

**Output**

| Flag | Meaning |
|------|---------|
| `-o, --output` | Results log file (default `<domain>.txt` in cwd) |
| `-v, --verbose` | List every response, not just notable ones |
| `-i, --only-interesting` | Summary only (skip per-technique sections) |
| `--show-curl` | Print the cURL command under each shown result |
| `--curl-file` | Write a cURL command for every saved request to a file |
| `--hide-status` | Comma-separated status codes to hide from console |
| `--size-delta` | Min body-size delta vs baseline to flag (default 25) |
| `--save-status` | Only log responses with these status codes, e.g. `200,301,302` |
| `--save-size-anomaly BYTES` | Only log responses whose size differs from baseline by ≥ BYTES |

`--save-status` and `--save-size-anomaly` combine with **OR** — a response is
logged if it matches either filter. With neither set, everything is logged.
These filters shape the saved log and the `--curl-file`; the console view is
controlled separately by `-v`, `-i`, `--hide-status` and `--size-delta`.

### Using `--burp-file`

Save a raw request from Burp Repeater (*right-click → Save item*) and pass the
file directly. unforbidden reads the method, reconstructs the URL from the
`Host` header and request path, imports all headers, and uses the body (if any).
CLI flags always win over values from the file:

```bash
# Use everything from the file as-is
python3 unforbidden.py --burp-file req.txt

# File was captured over HTTP, not HTTPS
python3 unforbidden.py --burp-file req.txt --burp-scheme http

# Override the URL but keep the file's method, headers and body
python3 unforbidden.py --burp-file req.txt -u https://prod.example.com/admin

# Add an extra header on top of what the file provides
python3 unforbidden.py --burp-file req.txt -H 'X-Forwarded-For: 127.0.0.1'
```

## Checks performed

| Category | Source | Description |
|----------|--------|-------------|
| `verbs` | `payloads/httpmethods` | Every HTTP/WebDAV method against the target |
| `verbs-case` | derived | Case-mutated methods (e.g. `gEt`) |
| `method-override` | built-in | Query-string method override, e.g. `?_method=PUT`, `?_HttpMethod=DELETE` |
| `headers` | `payloads/headers` × `payloads/ips` | IP-trust / forwarding headers with spoofed source addresses |
| `simpleheaders` | `payloads/simpleheaders` | Method-override, `X-Original-URL`/`X-Rewrite-URL`, `X-Forwarded-Port`, `Content-Type`, etc. |
| `url-override` | built-in | Rewrite/override headers (`X-Original-URL`, `X-Rewrite-URL`, …) pointing at the target path, requested against both the input URL and the site root |
| `midpaths` | `payloads/midpaths` | Traversal / normalization payloads inserted before the final path segment |
| `endpaths` | `payloads/endpaths` | Suffix / extension / query payloads appended to the path |
| `unicode` | `payloads/unicode` | Unicode / overlong-UTF-8 / `%uXXXX` separator encodings, appended and inserted |
| `path-case` | derived | Case-mutated path |
| `path-encode` | derived | URL-encoding variants of the final path segment: per-character `%XX`, full-segment `%XX` (lower + upper hex), double-encode `%25XX`, IIS `%uXXXX`, full-width Unicode, and encoded path-separator (`%2f`, `%252f`, overlong UTF-8) |
| `path-version` | derived | Substitute API version tokens in the path (`/v3/` → `/v0/`…`/v6/`); only fires when the path contains a version token |
| `host-override` | `payloads/hosts` | Replace the `Host` header with internal/localhost values; also sends a blank `Host` header |
| `param-inject` | `payloads/params` | Append common privilege-escalation query parameters (`isAdmin=true`, `role=admin`, …) to every URL |
| `useragents` | `payloads/useragents` | User-Agent fuzzing |

A **baseline** request is taken first; each result is compared against it, and
anything that returns 2xx/3xx, changes the status code, or changes the response
size by more than `--size-delta` bytes is flagged in the findings summary.

Scan results are shown as aligned tables with `CODE`, `SIZE`, `METHOD` and
`MUTATION` columns per technique; the findings summary adds a `CATEGORY` column.

### cURL export

Exported commands use `-k -g --path-as-is` so the exact bypass payload (raw
`../`, `//`, `[::1]`, `??`, …) is sent verbatim without curl normalising or
glob-expanding it. `--curl-file hits.sh` gives you a replayable script of every
saved request.

## Payloads

Everything in `payloads/` is a plain newline-delimited wordlist taken from
nomore403 — edit or extend them freely. `simpleheaders` uses the token `/admin`
as a placeholder that is replaced with the actual target path at runtime.

## Credits

- Original 403bypasser — Yunus Emre SERT (yunemse48)
- Bypass techniques & payloads — nomore403 (devploit)
