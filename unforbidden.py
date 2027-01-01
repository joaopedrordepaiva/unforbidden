#!/usr/bin/env python3
"""
unforbidden
===========
A 403/401 access-control bypass scanner.

Combines the original 403bypasser (yunemse48) workflow with the full set of
checks performed by nomore403 (devploit/nomore403), driven by the payload files
in ./payloads:

  verbs          - every HTTP method in payloads/httpmethods
  verbs-case     - case-mutated HTTP methods (e.g. "gEt")
  headers        - every header in payloads/headers x every IP in payloads/ips
  simpleheaders  - header/value pairs in payloads/simpleheaders
                   (method-override, X-Original-URL/X-Rewrite-URL, etc.)
  midpaths       - payloads/midpaths inserted before the final path segment
  endpaths       - payloads/endpaths appended to the full path
  path-case      - case-mutated path
  useragents     - payloads/useragents (optional)

For legal, authorized testing only.
"""

import argparse
import os
import re
import shlex
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse, urlunparse

import requests
import validators
import tldextract
from colorama import init, Fore, Style
from requests.packages.urllib3.exceptions import InsecureRequestWarning

init()
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

PAYLOAD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "payloads")
PATH_PLACEHOLDER = "/admin"  # value used in payloads/simpleheaders for "the target path"

CATEGORY_ORDER = [
    "verbs", "verbs-case", "method-override",
    "headers", "simpleheaders", "url-override", "host-override",
    "midpaths", "endpaths", "unicode", "path-case", "path-encode",
    "path-version", "param-inject", "useragents",
]

# Which technique categories each scan profile enables.
SCAN_PROFILES = {
    "fast":       ["verbs", "verbs-case", "method-override", "simpleheaders",
                   "url-override", "endpaths", "path-case", "path-encode",
                   "path-version"],
    "normal":     ["verbs", "verbs-case", "method-override", "headers",
                   "simpleheaders", "url-override", "host-override",
                   "midpaths", "endpaths", "unicode", "path-case", "path-encode",
                   "path-version", "param-inject"],
    "aggressive": ["verbs", "verbs-case", "method-override", "headers",
                   "simpleheaders", "url-override", "host-override",
                   "midpaths", "endpaths", "unicode", "path-case", "path-encode",
                   "path-version", "param-inject", "useragents"],
    "path":       ["midpaths", "endpaths", "unicode", "path-case", "path-encode",
                   "path-version"],
    "header":     ["headers", "simpleheaders", "url-override", "method-override",
                   "host-override"],
}

# HTTP methods tried by the query-string method-override check.
OVERRIDE_METHODS = ["POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD", "GET"]
OVERRIDE_PARAMS = ["_method", "_HttpMethod", "X-HTTP-Method-Override"]
# Headers that make a proxy/back-end re-route to another path (sent against the root).
URL_OVERRIDE_HEADERS = ["X-Original-URL", "X-Rewrite-URL", "X-Override-URL",
                        "X-HTTP-DestinationURL", "Request-Uri", "Referer"]

# Regex to find version tokens like /v1/, /v2, /V3/ anywhere in a path.
_VERSION_RE = re.compile(r"(?<=/)(v)(\d+)(?=[./]|$)", re.IGNORECASE)

# Human-readable description templates per category.  {} is replaced with the job note.
_DESCRIPTIONS = {
    "verbs":          "HTTP method: {}",
    "verbs-case":     "Case-mutated method: {}",
    "method-override":"Query-string method override: {}",
    "headers":        "IP-trust header: {}",
    "simpleheaders":  "Header injection: {}",
    "url-override":   "URL-rewrite header: {}",
    "host-override":  "{}",
    "midpaths":       "Traversal token before last segment: {}",
    "endpaths":       "Suffix appended to path: {}",
    "unicode":        "Unicode/overlong separator injected: {}",
    "path-case":      "Case-mutated path: {}",
    "path-encode":    "Path segment encoded: {}",
    "path-version":   "API version substituted: {}",
    "param-inject":   "Query parameter appended: {}",
    "useragents":     "User-Agent replaced: {}",
}


def describe_job(job):
    """Return a plain-English description of what this bypass job modifies."""
    note = job.note or job.url
    fmt = _DESCRIPTIONS.get(job.category)
    return fmt.format(note) if fmt else note

_thread_local = threading.local()
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

DIM   = Style.DIM
RESET = Style.RESET_ALL
BOLD  = Style.BRIGHT

# ---------------------------------------------------------------------------
# Logging  (image style: HH:MM:SS [tag] LEVEL  msg :: val)
# ---------------------------------------------------------------------------

_DATA_PAD  = " " * 4
_DESC_WIDTH = 50  # fixed visual width of the DESCRIPTION column


def _log(tag, tag_color, label, msg, val=None):
    tg = tag_color + BOLD + tag + RESET
    lb = tag_color + BOLD + label + RESET
    if val is not None:
        body = BOLD + str(msg) + RESET + f"  {DIM}::{RESET}  " + str(val)
    else:
        body = str(msg)
    print(f"  {tg} {lb}  {body}")


def log_info(msg, val=None):
    _log("[>]", Fore.GREEN,            "INFO ", msg, val)

def log_stage(msg, val=None):
    _log("[#]", Fore.CYAN,             "STAGE", msg, val)

def log_start(msg, val=None):
    _log("[*]", Fore.CYAN,             "START", msg, val)

def log_fail(msg, val=None):
    _log("[!]", Fore.RED,              "FAIL ", msg, val)


def session():
    """A per-thread requests.Session (Session objects are not thread-safe)."""
    s = getattr(_thread_local, "session", None)
    if s is None:
        s = requests.Session()
        _thread_local.session = s
    return s


class RateLimiter:
    """Global requests-per-second throttle shared across worker threads."""

    def __init__(self, rate):
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self.lock = threading.Lock()
        self.next_slot = 0.0

    def wait(self):
        if not self.interval:
            return
        with self.lock:
            now = time.monotonic()
            slot = max(now, self.next_slot)
            self.next_slot = slot + self.interval
        delay = slot - time.monotonic()
        if delay > 0:
            time.sleep(delay)


# --------------------------------------------------------------------------- #
#  Presentation helpers                                                        #
# --------------------------------------------------------------------------- #
def vlen(text):
    """Visible length of a string, ignoring ANSI colour codes."""
    return len(_ANSI_RE.sub("", text))


def box(lines, colour=Fore.CYAN + BOLD):
    inner = max(vlen(l) for l in lines)
    print(colour + "┌" + "─" * (inner + 2) + "┐" + RESET)
    for l in lines:
        pad = " " * (inner - vlen(l))
        print(colour + "│ " + RESET + l + pad + colour + " │" + RESET)
    print(colour + "└" + "─" * (inner + 2) + "┘" + RESET)


def banner():
    print()
    try:
        import pyfiglet
        for font in ("shadow", "big", "slant", "standard"):
            try:
                art = pyfiglet.figlet_format("UNFORBIDDEN", font=font)
                if art.strip():
                    for line in art.splitlines():
                        if line.strip():
                            print(Fore.LIGHTCYAN_EX + BOLD + line + RESET)
                    break
            except Exception:
                continue
        else:
            print(Fore.LIGHTCYAN_EX + BOLD + "  UNFORBIDDEN" + RESET)
    except ImportError:
        print(Fore.LIGHTCYAN_EX + BOLD + "  UNFORBIDDEN" + RESET)
    print(f"  {Fore.CYAN}--| {RESET}"
          + Fore.WHITE + BOLD + "403/401 access-control bypass scanner" + RESET)
    print()


def colour_for(status):
    if status in (200, 201, 202, 204):
        return Fore.GREEN + BOLD
    if status in (301, 302, 303, 307, 308):
        return Fore.BLUE + BOLD
    if status in (401, 403):
        return Fore.MAGENTA + BOLD
    if status == 404:
        return Fore.LIGHTBLACK_EX + BOLD
    if status and 500 <= status < 600:
        return Fore.RED + BOLD
    return Fore.WHITE + BOLD


def status_cell(status, error=None):
    if error:
        return Fore.RED + BOLD + f"{'ERR':>4}" + RESET
    return colour_for(status) + f"{status:>4}" + RESET


def distribution(results):
    """A compact, coloured 'code×count' summary for a group of results."""
    counter = Counter("ERR" if r.error else r.status for r in results)
    parts = []
    for key, n in sorted(counter.items(), key=lambda kv: (kv[0] == "ERR", kv[0])):
        if key == "ERR":
            parts.append(Fore.RED + BOLD + f"ERR×{n}" + RESET)
        else:
            parts.append(colour_for(key) + f"{key}×{n}" + RESET)
    return "  ".join(parts)


def progress_bar(done, total, width=32):
    if not sys.stdout.isatty():
        return
    pct = done / total if total else 1
    filled = int(width * pct)
    bar = "█" * filled + "░" * (width - filled)
    sys.stdout.write(f"\r  {Fore.CYAN}{bar}{RESET} {done}/{total} ({int(pct*100)}%) ")
    sys.stdout.flush()


def clear_line():
    if not sys.stdout.isatty():
        return
    sys.stdout.write("\r" + " " * 70 + "\r")
    sys.stdout.flush()


# --------------------------------------------------------------------------- #
#  Payload loading                                                            #
# --------------------------------------------------------------------------- #
def load_lines(name):
    path = os.path.join(PAYLOAD_DIR, name)
    if not os.path.exists(path):
        log_fail("missing payload file", DIM + path + RESET)
        return []
    out = []
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for raw in fh:
            line = raw.rstrip("\r\n")
            if not line or line.startswith("#"):
                continue
            out.append(line)
    return out


def split_path(full_path):
    """Return (prefix_including_last_slash, last_segment) for midpath insertion."""
    if "/" not in full_path:
        return "/", full_path
    idx = full_path.rfind("/")
    return full_path[: idx + 1], full_path[idx + 1:]


def case_mutate(text):
    """Alternate the case of alphabetic characters."""
    out, upper = [], True
    for ch in text:
        if ch.isalpha():
            out.append(ch.upper() if upper else ch.lower())
            upper = not upper
        else:
            out.append(ch)
    return "".join(out)


def parse_burp_file(path, scheme="https"):
    """Parse a raw Burp Suite HTTP request file.
    Returns (method, full_url, headers_dict, body_or_None).
    Scheme defaults to 'https'; pass 'http' for plain-HTTP targets.
    """
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        raw = fh.read()
    raw = raw.replace("\r\n", "\n")
    if "\n\n" in raw:
        head, body_raw = raw.split("\n\n", 1)
        body = body_raw.strip() or None
    else:
        head, body = raw.strip(), None
    lines = [ln for ln in head.split("\n") if ln.strip()]
    if not lines:
        raise ValueError("Empty Burp request file")
    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError(f"Cannot parse request line: {lines[0]!r}")
    method = parts[0].upper()
    req_path = parts[1]
    headers = {}
    for ln in lines[1:]:
        if ":" not in ln:
            continue
        name, val = ln.split(":", 1)
        headers[name.strip()] = val.strip()
    host = next((v for k, v in headers.items() if k.lower() == "host"), None)
    if not host:
        raise ValueError("No Host header found in Burp request file")
    return method, f"{scheme}://{host}{req_path}", headers, body


def pct(char, upper=False):
    """Percent-encode a single character using its UTF-8 bytes."""
    fmt = "02X" if upper else "02x"
    return "".join(f"%{b:{fmt}}" for b in char.encode("utf-8"))


# --------------------------------------------------------------------------- #
#  Data holders                                                               #
# --------------------------------------------------------------------------- #
class Job:
    __slots__ = ("category", "method", "url", "headers", "data", "note", "raw_url")

    def __init__(self, category, method, url, headers=None, data=None, note="",
                 raw_url=False):
        self.category = category
        self.method = method
        self.url = url
        self.headers = headers or {}
        self.data = data
        self.note = note
        self.raw_url = raw_url  # bypass requests' URL normalisation (path-encode)


class Result:
    __slots__ = ("job", "status", "size", "content_type", "redirect_to", "error")

    def __init__(self, job, status=None, size=0, content_type="", redirect_to="", error=None):
        self.job = job
        self.status = status
        self.size = size
        self.content_type = content_type
        self.redirect_to = redirect_to
        self.error = error


# --------------------------------------------------------------------------- #
#  Scanner                                                                    #
# --------------------------------------------------------------------------- #
class Scanner:
    def __init__(self, base, path, args, limiter):
        self.base = base.rstrip("/")
        if "?" in path:
            pure_path, inline_query = path.split("?", 1)
        else:
            pure_path, inline_query = path, ""
        self.path = pure_path if pure_path.startswith("/") else "/" + pure_path
        qs_parts = [p for p in [inline_query, getattr(args, "params", None)] if p]
        self.query = "&".join(qs_parts) if qs_parts else ""
        self.target = self.base + self.path + ("?" + self.query if self.query else "")
        self.args = args
        self.limiter = limiter
        self.domain = tldextract.extract(self.base).domain or "output"
        self.baseline = None

    @property
    def bmethod(self):
        return getattr(self.args, "method", None) or "GET"

    def _url(self, path):
        """Build a URL from a path component, preserving the baseline query string."""
        return self.base + path + ("?" + self.query if self.query else "")

    def _url_append(self, suffix):
        """Append a suffix (path or query token) to the target URL correctly."""
        if not self.query:
            return self.target + suffix
        if suffix.startswith("?"):
            return self.target + "&" + suffix[1:]
        if suffix.startswith("&"):
            return self.target + suffix
        return self.base + self.path + suffix + "?" + self.query

    # ---- request primitive -------------------------------------------------
    def effective_headers(self, job):
        headers = dict(self.args.extra_headers)
        headers.setdefault("User-Agent", self.args.user_agent)
        headers.update(job.headers)
        return headers

    def _raw_send(self, job):
        """Send a request with the URL path verbatim, bypassing requests'
        percent-encoding normalisation (which decodes unreserved chars and
        breaks IIS %uXXXX sequences).  path_url is a property computed from
        self.url via urlsplit, which never decodes %XX — so setting req.url
        directly is enough."""
        req = requests.models.PreparedRequest()
        req.method = job.method.upper()
        req.headers = requests.structures.CaseInsensitiveDict(
            self.effective_headers(job))
        body = job.data
        req.body = body.encode() if isinstance(body, str) else body
        req.hooks = requests.hooks.default_hooks()
        req.url = job.url
        return session().send(
            req, timeout=self.args.timeout, allow_redirects=False,
            verify=False, proxies=self.args.proxies,
        )

    def do(self, job):
        self.limiter.wait()
        try:
            if job.raw_url:
                r = self._raw_send(job)
            else:
                r = session().request(
                    job.method, job.url, headers=self.effective_headers(job),
                    data=job.data, timeout=self.args.timeout, allow_redirects=False,
                    verify=False, proxies=self.args.proxies,
                )
            ct = r.headers.get("Content-Type", "").split(";")[0].strip().lower()
            redir = r.headers.get("Location", "")
            return Result(job, r.status_code, len(r.content), ct, redir)
        except requests.exceptions.RequestException as e:
            return Result(job, error=type(e).__name__)

    # ---- cURL export -------------------------------------------------------
    def curl_command(self, job):
        parts = ["curl", "-k", "-s", "-g", "--path-as-is",
                 "-o", "/dev/null", "-w", "%{http_code}"]
        if self.args.proxy:
            parts += ["-x", self.args.proxy]
        if job.method != "GET":
            parts += ["-X", job.method]
        for k, v in self.effective_headers(job).items():
            parts += ["-H", f"{k}: {v}"]
        if job.data:
            parts += ["--data", str(job.data)]
        parts.append(job.url)
        return " ".join(shlex.quote(p) for p in parts)

    # ---- job generation ----------------------------------------------------
    def build_jobs(self):
        jobs = []
        prefix, last = split_path(self.path)
        body = getattr(self.args, "body", None)

        for m in load_lines("httpmethods"):
            jobs.append(Job("verbs", m, self.target, data=body, note=m))
            mutated = case_mutate(m)
            if mutated != m:
                jobs.append(Job("verbs-case", mutated, self.target, data=body,
                                note=mutated))

        ips = load_lines("ips")
        for h in load_lines("headers"):
            for ip in ips:
                jobs.append(Job("headers", self.bmethod, self.target,
                                headers={h: ip}, data=body, note=f"{h}: {ip}"))

        for line in load_lines("simpleheaders"):
            parts = line.split(" ", 1)
            if len(parts) != 2:
                continue
            hname, hval = parts[0], parts[1]
            if hval == PATH_PLACEHOLDER:
                hval = self.path
            jobs.append(Job("simpleheaders", self.bmethod, self.target,
                            headers={hname: hval}, data=body,
                            note=f"{hname}: {hval}"))

        if last:
            for mp in load_lines("midpaths"):
                jobs.append(Job("midpaths", self.bmethod,
                                self._url(prefix + mp + last),
                                data=body, note=prefix + mp + last))

        for ep in load_lines("endpaths"):
            jobs.append(Job("endpaths", self.bmethod,
                            self._url_append(ep),
                            data=body, note=self.path + ep))

        mutated_path = case_mutate(self.path)
        if mutated_path != self.path:
            jobs.append(Job("path-case", self.bmethod, self._url(mutated_path),
                            data=body, note=mutated_path))

        # path-encode: encode the characters of the final path segment to bypass
        # ACLs that inspect the raw request URL before the back-end decodes it.
        # Variants that encode unreserved chars use raw_url=True so requests does
        # not normalise them away; double-encoded and overlong forms are sent as-is.
        if last:
            # 1. per-character lowercase %XX (unreserved → raw_url required)
            for i, ch in enumerate(last):
                mut = last[:i] + pct(ch) + last[i+1:]
                jobs.append(Job("path-encode", self.bmethod,
                                self._url(prefix + mut), data=body,
                                note=prefix + mut, raw_url=True))

            # 2. per-character double-encode %25XX (requests-safe)
            for i, ch in enumerate(last):
                enc = f"%25{ord(ch):02x}"
                mut = last[:i] + enc + last[i+1:]
                jobs.append(Job("path-encode", self.bmethod,
                                self._url(prefix + mut), data=body,
                                note=prefix + mut))

            # 3. full segment: all chars lowercase %XX (raw_url)
            full_lower = "".join(pct(c) for c in last)
            jobs.append(Job("path-encode", self.bmethod,
                            self._url(prefix + full_lower), data=body,
                            note=prefix + full_lower, raw_url=True))

            # 4. full segment: all chars uppercase %XX (raw_url)
            full_upper = "".join(pct(c, upper=True) for c in last)
            if full_upper != full_lower:
                jobs.append(Job("path-encode", self.bmethod,
                                self._url(prefix + full_upper), data=body,
                                note=prefix + full_upper, raw_url=True))

            # 5. full segment: double-encode all %25XX (requests-safe)
            full_double = "".join(f"%25{ord(c):02x}" for c in last)
            jobs.append(Job("path-encode", self.bmethod,
                            self._url(prefix + full_double), data=body,
                            note=prefix + full_double))

            # 6. full segment: IIS %uXXXX encoding (raw_url — requests encodes
            #    the % in %u to %25 otherwise)
            full_iis = "".join(f"%u{ord(c):04x}" for c in last)
            jobs.append(Job("path-encode", self.bmethod,
                            self._url(prefix + full_iis), data=body,
                            note=prefix + full_iis, raw_url=True))

            # 7. full segment: full-width Unicode equivalents (U+FF01–U+FF5E)
            #    requests encodes these to their correct UTF-8 %XX form
            fullwidth = "".join(
                chr(0xFF00 + ord(c) - 0x20) if 0x21 <= ord(c) <= 0x7E else c
                for c in last
            )
            if fullwidth != last:
                jobs.append(Job("path-encode", self.bmethod,
                                self._url(prefix + fullwidth), data=body,
                                note=prefix + fullwidth))

            # 8. encoded path separator (the slash before the last segment).
            # For root-level paths (/admin) parent is empty after stripping;
            # fall back to "/" so the URL path starts with /%2fadmin, not %2fadmin.
            parent = prefix.rstrip("/") or "/"
            for slash in ("%2f", "%2F", "%252f", "%c0%af", "%e0%80%af"):
                jobs.append(Job("path-encode", self.bmethod,
                                self._url(parent + slash + last), data=body,
                                note=parent + slash + last))

        # query-string method override, e.g. /admin?_method=PUT
        qsep = "&" if "?" in self.target else "?"
        for param in OVERRIDE_PARAMS:
            for m in OVERRIDE_METHODS:
                jobs.append(Job("method-override", self.bmethod,
                                f"{self.target}{qsep}{param}={m}",
                                data=body, note=f"{param}={m}"))

        # url/path override headers: sent against the input URL AND the site root.
        # The root variant is the classic trick (request an allowed path while the
        # header points the back-end at the forbidden one); the input-URL variant
        # covers back-ends that honour the header on the requested path itself.
        root = self.base + "/"
        dests = [(self.target, self.path)]
        if root != self.target:
            dests.append((root, "/"))
        for h in URL_OVERRIDE_HEADERS:
            for dest_url, dest_label in dests:
                jobs.append(Job("url-override", self.bmethod, dest_url,
                                headers={h: self.path}, data=body,
                                note=f"{h}: {self.path} @ {dest_label}"))

        # unicode / overlong-encoding separators (appended and inserted)
        for token in load_lines("unicode"):
            jobs.append(Job("unicode", self.bmethod,
                            self._url_append(token),
                            data=body, note=self.path + token))
            if last:
                jobs.append(Job("unicode", self.bmethod,
                                self._url(prefix + token + last),
                                data=body, note=prefix + token + last))

        # host-override: replace the Host header with values that may bypass
        # access controls tied to virtual-host routing decisions.
        for hval in load_lines("hosts"):
            jobs.append(Job("host-override", self.bmethod, self.target,
                            headers={"Host": hval}, data=body,
                            note=f"Host: {hval}"))
        # Blank Host header — some proxies pass it through as absent
        jobs.append(Job("host-override", self.bmethod, self.target,
                        headers={"Host": ""}, data=body,
                        note="Host: (blank)"))

        # param-inject: append common privilege-escalation query parameters
        qsep_pi = "&" if "?" in self.target else "?"
        for pv in load_lines("params"):
            jobs.append(Job("param-inject", self.bmethod,
                            f"{self.target}{qsep_pi}{pv}",
                            data=body, note=pv))

        # path-version: substitute version tokens in the path (e.g. /v3/ → /v1/)
        vm = _VERSION_RE.search(self.path)
        if vm:
            cur = int(vm.group(2))
            for v in range(max(0, cur - 3), cur + 4):
                if v == cur:
                    continue
                new_path = self.path[:vm.start(2)] + str(v) + self.path[vm.end(2):]
                jobs.append(Job("path-version", self.bmethod, self._url(new_path),
                                data=body, note=new_path))

        for ua in load_lines("useragents"):
            jobs.append(Job("useragents", self.bmethod, self.target,
                            headers={"User-Agent": ua}, data=body, note=ua[:60]))

        # Filter by selected techniques or scan profile.
        if self.args.techniques:
            allowed = set(self.args.techniques)
        else:
            allowed = set(SCAN_PROFILES[self.args.scan])
            if self.args.user_agents:
                allowed.add("useragents")
        return [j for j in jobs if j.category in allowed]

    # ---- classification ----------------------------------------------------
    def interesting(self, res, baseline):
        bstatus, bsize = baseline.status, baseline.size
        if res.error or res.status is None:
            return False
        if self.args.hide_status and res.status in self.args.hide_status:
            return False
        if res.status in (200, 201, 202, 204, 301, 302, 303, 307, 308):
            return True
        if res.status != bstatus:
            # 405 from a verb/method probe just means the method is rejected — not a bypass.
            if res.status == 405 and res.job.category in ("verbs", "verbs-case", "method-override"):
                return False
            return True
        # Same status — check secondary signals that indicate a meaningfully different response.
        # Content-type change: suggests the request was handled by a different server or path.
        if res.content_type and baseline.content_type and res.content_type != baseline.content_type:
            return True
        # Relative size shift >50%: too large to be normal error-page variation.
        if bsize > 0 and abs(res.size - bsize) / bsize > 0.50:
            return True
        # Non-error size delta (for 2xx/3xx baselines, the absolute threshold still applies).
        if res.status < 400 and abs(res.size - bsize) > self.args.size_delta:
            return True
        return False

    def diff_summary(self, res, baseline):
        """Compact human-readable description of how res differs from baseline."""
        parts = []
        if res.status != baseline.status:
            parts.append(f"status {baseline.status}\u2192{res.status}")
        bsize = baseline.size
        if bsize > 0:
            pct = (res.size - bsize) / bsize * 100
            if abs(pct) >= 1:
                sign = "+" if pct > 0 else ""
                parts.append(f"size {sign}{pct:.0f}%  ({baseline.size}\u2192{res.size})")
        elif res.size != bsize:
            parts.append(f"size {bsize}\u2192{res.size}")
        if res.content_type and baseline.content_type and res.content_type != baseline.content_type:
            parts.append(f"ctype {baseline.content_type}\u2192{res.content_type}")
        if res.redirect_to:
            parts.append(f"\u2192 {res.redirect_to[:80]}")
        return "  \u00b7  ".join(parts)

    def should_save(self, res, bsize):
        """Apply --save-status / --save-size-anomaly filters to the log."""
        sf = self.args.save_status
        zf = self.args.save_size_anomaly
        if not sf and zf is None:
            return True  # no filters -> save everything
        if res.error:
            return False
        if sf and res.status in sf:
            return True
        if zf is not None and abs(res.size - bsize) >= zf:
            return True
        return False

    # ---- row rendering -----------------------------------------------------
    def row(self, res, indent="  ", show_cat=False, diff=""):
        st = status_cell(res.status, res.error)
        size = "-" if res.error else str(res.size)
        method = f"{Fore.CYAN}{res.job.method:<9}{RESET}"
        cat = f"{DIM}{res.job.category:<17}{RESET}" if show_cat else ""
        raw = describe_job(res.job)
        # Truncate + pad description to a fixed visual width so CHANGE stays aligned.
        if len(raw) > _DESC_WIDTH:
            detail = raw[:_DESC_WIDTH - 1] + "\u2026"
        else:
            detail = raw.ljust(_DESC_WIDTH)
        change = f"  {DIM}{diff}{RESET}" if diff else ""
        return f"{indent}{st}  {size:>8}  {method}  {cat}{detail}{change}"

    @staticmethod
    def column_header(indent="  ", show_cat=False):
        cat = f"{'CATEGORY':<17}" if show_cat else ""
        desc = f"{'DESCRIPTION':<{_DESC_WIDTH}}"
        head = f"{indent}{'CODE':>4}  {'SIZE':>8}  {'METHOD':<9}  {cat}{desc}  CHANGE"
        rule = indent + "─" * (len(head) - len(indent) + 20)
        return DIM + head + RESET + "\n" + DIM + rule + RESET

    # ---- run ---------------------------------------------------------------
    def run(self):
        print()
        log_start("target acquired",
                  Fore.CYAN + BOLD + self.target + RESET)

        self.baseline = self.do(Job("baseline", self.bmethod, self.target,
                                    data=getattr(self.args, "body", None)))
        if self.baseline.error:
            log_fail("baseline request failed",
                     Fore.RED + self.baseline.error + RESET
                     + "  —  target unreachable, skipping")
            print()
            return []
        bstatus, bsize = self.baseline.status, self.baseline.size
        log_info("baseline",
                 colour_for(bstatus) + str(bstatus) + RESET
                 + f"  {DIM}{self.bmethod}  size {bsize}{RESET}")

        jobs = self.build_jobs()
        ncats = len(set(j.category for j in jobs))
        rate = f"{self.args.rate}/s" if self.args.rate else "unlimited"
        if self.args.techniques:
            profile_label = "technique " + "+".join(self.args.techniques)
        else:
            profile_label = f"profile {self.args.scan}"
        log_info("worker strategy",
                 Fore.LIGHTCYAN_EX + BOLD + " ".join(profile_label.split()[1:]) + RESET
                 + f"  {DIM}requests{RESET}={BOLD}{len(jobs)}{RESET}"
                 + f"  {DIM}techniques{RESET}={ncats}"
                 + f"  {DIM}threads{RESET}={self.args.threads}"
                 + f"  {DIM}rate{RESET}={rate}")
        print()

        if not jobs:
            log_info("no requests for this profile")
            print()
            return []

        results, total, done = [], len(jobs), 0
        with ThreadPoolExecutor(max_workers=self.args.threads) as pool:
            futures = [pool.submit(self.do, j) for j in jobs]
            for fut in as_completed(futures):
                results.append(fut.result())
                done += 1
                if done % 5 == 0 or done == total:
                    progress_bar(done, total)
        clear_line()

        self.display(results, self.baseline)
        self.save(results, self.baseline)
        return results

    # ---- display -----------------------------------------------------------
    def display(self, results, baseline):
        bstatus = baseline.status
        groups = {}
        for r in results:
            groups.setdefault(r.job.category, []).append(r)

        if not self.args.only_interesting:
            for cat in CATEGORY_ORDER:
                rows = groups.get(cat)
                if not rows:
                    continue
                log_stage(cat,
                          DIM + f"({len(rows)})" + RESET
                          + "   " + distribution(rows))

                shown = rows if self.args.verbose else \
                    [r for r in rows if self.interesting(r, baseline)]
                if shown:
                    print(self.column_header(indent="    "))
                for r in sorted(shown, key=lambda x: (x.error is not None, x.status or 999)):
                    diff = self.diff_summary(r, baseline) if self.interesting(r, baseline) else ""
                    print(self.row(r, indent="    ", diff=diff))
                    if self.args.show_curl:
                        print(f"        {DIM}$ {self.curl_command(r.job)}{RESET}")
                if not shown and not self.args.verbose:
                    print(f"    {DIM}nothing notable{RESET}")
                print()

        hits = [r for r in results if self.interesting(r, baseline)]
        hit_color = Fore.LIGHTGREEN_EX if hits else Fore.YELLOW
        print()
        log_start("FINDINGS",
                  hit_color + BOLD
                  + f"{len(hits)} potentially interesting result(s)" + RESET)
        print(f"  {Fore.CYAN}{'─' * 58}{RESET}")
        if not hits:
            log_info("no responses differed from the baseline",
                     DIM + str(bstatus) + RESET)
        else:
            print(self.column_header(indent="  ", show_cat=True))
            for r in sorted(hits, key=lambda x: (x.status or 999)):
                diff = self.diff_summary(r, baseline)
                print(self.row(r, indent="  ", show_cat=True, diff=diff))
                if self.args.show_curl:
                    print(f"      {DIM}$ {self.curl_command(r.job)}{RESET}")
        print()

    # ---- save --------------------------------------------------------------
    def save(self, results, baseline):
        bstatus, bsize = baseline.status, baseline.size
        to_save = [r for r in results if self.should_save(r, bsize)]
        filtered = len(results) - len(to_save)

        out_path = self.args.output or os.path.join(os.getcwd(), self.domain + ".txt")
        try:
            with open(out_path, "a", encoding="utf-8") as fh:
                fh.write(f"\n### Target: {self.target} "
                         f"(baseline {bstatus}, size {bsize}, "
                         f"{'technique ' + '+'.join(self.args.techniques) if self.args.techniques else 'profile ' + self.args.scan})\n")
                for r in to_save:
                    if r.error:
                        fh.write(f"{r.job.method} {r.job.url} ERROR {r.error} "
                                 f"[{r.job.category}] {r.job.note}\n")
                    else:
                        fh.write(f"{r.job.method} {r.job.url} {r.status} "
                                 f"size={r.size} [{r.job.category}] {r.job.note}\n")
            note = f" ({filtered} filtered out)" if filtered else ""
            log_info("log written",
                     Fore.GREEN + f"{len(to_save)} rows{note}" + RESET
                     + f"  {DIM}→  {out_path}{RESET}")
        except OSError as e:
            log_fail("could not write output file", str(e))

        if self.args.curl_file:
            try:
                with open(self.args.curl_file, "a", encoding="utf-8") as cf:
                    cf.write(f"# Target: {self.target} (profile {self.args.scan})\n")
                    for r in to_save:
                        cf.write(self.curl_command(r.job) + "\n")
                log_info("cURL commands written",
                         DIM + self.args.curl_file + RESET)
            except OSError as e:
                log_fail("could not write cURL file", str(e))
        print()


# --------------------------------------------------------------------------- #
#  CLI plumbing                                                               #
# --------------------------------------------------------------------------- #
def parse_targets(args):
    if args.url:
        if not validators.url(args.url):
            log_fail("invalid URL for -u/--url")
            sys.exit(1)
        urls = [args.url]
    elif args.urllist:
        if not os.path.exists(args.urllist):
            log_fail("URL list path does not exist", DIM + args.urllist + RESET)
            sys.exit(1)
        with open(args.urllist, "r", encoding="utf-8", errors="ignore") as fh:
            urls = [x.strip() for x in fh if x.strip()]
    else:
        log_fail("provide a URL (-u) or a URL list (-U)")
        sys.exit(1)

    if args.dir:
        dirs = [args.dir]
    elif args.dirlist:
        if not os.path.exists(args.dirlist):
            log_fail("directory list path does not exist", DIM + args.dirlist + RESET)
            sys.exit(1)
        with open(args.dirlist, "r", encoding="utf-8", errors="ignore") as fh:
            dirs = [x.strip() for x in fh if x.strip()]
    else:
        dirs = []

    targets = []
    for u in urls:
        parsed = urlparse(u)
        base = urlunparse((parsed.scheme, parsed.netloc, "", "", "", ""))
        url_path = parsed.path or "/"
        if parsed.query:
            url_path = url_path + "?" + parsed.query
        if dirs:
            targets.extend((base, d) for d in dirs)
        else:
            targets.append((base, url_path))
    return targets


def parse_header_args(values):
    headers = {}
    for item in values or []:
        if ":" not in item:
            print(Fore.YELLOW + f"[!] Ignoring malformed header '{item}' "
                  f"(expected 'Name: value')" + RESET)
            continue
        name, val = item.split(":", 1)
        headers[name.strip()] = val.strip()
    return headers


def parse_codes(value):
    return {int(s) for s in value.split(",") if s.strip().isdigit()} if value else set()


def main():
    banner()
    p = argparse.ArgumentParser(
        prog="unforbidden",
        description="403/401 access-control bypass scanner")

    tgt = p.add_argument_group("target")
    tgt.add_argument("-u", "--url", help="single URL, e.g. https://example.com/admin")
    tgt.add_argument("-U", "--urllist", help="file with one URL per line")
    tgt.add_argument("-d", "--dir", help="path to test, e.g. /admin (overrides URL path)")
    tgt.add_argument("-D", "--dirlist", help="file with one path per line")

    scan = p.add_argument_group("scan control")
    scan.add_argument("-s", "--scan", choices=list(SCAN_PROFILES), default="normal",
                      help="scan profile: fast | normal | aggressive | path | header "
                           "(default normal)")
    scan.add_argument("-T", "--technique", action="append", dest="techniques",
                      metavar="CATEGORY", choices=CATEGORY_ORDER,
                      help="run only this bypass category (repeatable); overrides -s. "
                           "choices: " + ", ".join(CATEGORY_ORDER))
    scan.add_argument("-t", "--threads", type=int, default=15,
                      help="concurrent threads (default 15)")
    scan.add_argument("-r", "--rate", type=float, default=0,
                      help="max requests per second across all threads (0 = unlimited)")
    scan.add_argument("--timeout", type=float, default=10,
                      help="per-request timeout seconds (default 10)")

    req = p.add_argument_group("request")
    req.add_argument("-H", "--header", action="append", dest="header",
                     help="extra header 'Name: value' (repeatable)")
    req.add_argument("-m", "--method",
                     help="HTTP method for bypass requests (default GET; overridden by "
                          "--burp-file)")
    req.add_argument("--data",
                     help="request body sent with every request, "
                          "e.g. 'a=1&b=2' or '{\"key\":\"val\"}'")
    req.add_argument("--data-file", metavar="FILE",
                     help="file whose contents are used as the request body "
                          "(overrides --data)")
    req.add_argument("--params",
                     help="extra query parameters appended to every URL, "
                          "e.g. 'token=abc&debug=1'")
    req.add_argument("--burp-file", metavar="FILE",
                     help="raw Burp Suite HTTP request file; sets URL, method, "
                          "headers and body (CLI flags take precedence)")
    req.add_argument("--burp-scheme", default="https", choices=["http", "https"],
                     help="URL scheme for --burp-file (default https)")
    req.add_argument("-x", "--proxy", help="proxy URL, e.g. http://127.0.0.1:8080")
    req.add_argument("-A", "--user-agent", default="unforbidden", help="default User-Agent")
    req.add_argument("--user-agents", action="store_true",
                     help="also fuzz User-Agent from payloads/useragents")

    out = p.add_argument_group("output")
    out.add_argument("-o", "--output", help="results log file (default <domain>.txt in cwd)")
    out.add_argument("-v", "--verbose", action="store_true",
                     help="list every response, not just notable ones")
    out.add_argument("-i", "--only-interesting", action="store_true",
                     help="summary only: skip the per-technique sections")
    out.add_argument("--show-curl", action="store_true",
                     help="print the cURL command under each shown result")
    out.add_argument("--curl-file",
                     help="write a cURL command for every (saved) request to this file")
    out.add_argument("--hide-status",
                     help="comma-separated status codes to hide from console, e.g. 404,403")
    out.add_argument("--size-delta", type=int, default=25,
                     help="min body-size difference vs baseline to flag (default 25)")
    out.add_argument("--save-status",
                     help="only log responses with these status codes, e.g. 200,301,302")
    out.add_argument("--save-size-anomaly", type=int, metavar="BYTES",
                     help="only log responses whose size differs from baseline by >= BYTES")

    args = p.parse_args()

    args.extra_headers = parse_header_args(args.header)
    args.proxies = {"http": args.proxy, "https": args.proxy} if args.proxy else None
    args.hide_status = parse_codes(args.hide_status)
    args.save_status = parse_codes(args.save_status)

    # Resolve request body: --data-file overrides --data
    args.body = None
    if args.data_file:
        if not os.path.exists(args.data_file):
            log_fail("--data-file not found", DIM + args.data_file + RESET)
            sys.exit(1)
        with open(args.data_file, "r", encoding="utf-8") as fh:
            args.body = fh.read()
    elif args.data:
        args.body = args.data

    # Parse Burp request file — CLI flags take precedence over its values
    if args.burp_file:
        if not os.path.exists(args.burp_file):
            log_fail("--burp-file not found", DIM + args.burp_file + RESET)
            sys.exit(1)
        try:
            b_method, b_url, b_headers, b_body = parse_burp_file(
                args.burp_file, scheme=args.burp_scheme)
        except (ValueError, OSError) as exc:
            log_fail("could not parse Burp file", str(exc))
            sys.exit(1)
        if not args.url and not args.urllist:
            args.url = b_url
        if not args.method:
            args.method = b_method
        if args.body is None:
            args.body = b_body
        # Burp headers are the baseline; -H headers override them
        merged = dict(b_headers)
        merged.update(args.extra_headers)
        args.extra_headers = merged
        log_info("burp-file",
                 Fore.CYAN + b_method + RESET + "  " + DIM + b_url + RESET)

    if not args.method:
        args.method = "GET"

    limiter = RateLimiter(args.rate)
    for base, path in parse_targets(args):
        Scanner(base, path, args, limiter).run()


if __name__ == "__main__":
    main()
