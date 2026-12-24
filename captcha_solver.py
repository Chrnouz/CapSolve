"""reCAPTCHA / hCaptcha / Turnstile detection and solving service.

One file. No build step, no part directory, no side modules - this is the
source of truth. Everything that used to live in bypassGoogle.py,
nopecha_solver.py and solve.py now lives here too, behind one interface.

The module exposes a FastAPI application and nothing else: there is no CLI,
no argparse, no argument parsing of any kind. Every knob is an HTTP field.

Providers:
  nopecha     api.nopecha.com        key: NopechaApiKey.txt / NOPECHA_KEY
  2captcha    2captcha.com           key: TwoCaptchaApiKey.txt / TWOCAPTCHA_KEY
  dev-mero    solver.dev-mero.com    key: DevMeroApiKey.txt / DEV_MERO_KEY

Fallback ladder:
  When an upstream rejects a sitekey for the endpoint it was handed
  (Nopecha answers "Invalid reCAPTCHA sitekey" for a v3 key sent to
  /v1/token/recaptcha2), the solver does not die on it. It walks the
  sibling endpoint - recaptcha2 <-> recaptcha3 - and if that fails too it
  moves to the next provider. The attempt log says which leg produced
  the token.

Coverage:
  reCAPTCHA v2 checkbox      recaptcha
  reCAPTCHA v2 invisible     recaptcha_invisible
  reCAPTCHA v3 badge         recaptcha3
  reCAPTCHA Enterprise v2    recaptcha_enterprise
  reCAPTCHA Enterprise v3    recaptcha_enterprise3
  hCaptcha                   hcaptcha
  hCaptcha Enterprise        hcaptcha_enterprise
  Cloudflare Turnstile       turnstile

Detection walks the HTML, the inline scripts and the external script bundles.
When the static markup holds no key, an optional Playwright render pass
re-renders the page and reads the DOM. Every family is detected from the key
shape as well as from the widget markup, so a page carrying two widgets at
once still resolves the right endpoint for the key that was picked.

HTTP surface:
    GET  /                    service index
    GET  /health              upstream reachability, balance, gate, caches
    GET  /metrics             latency windows and counters
    GET  /detect?url=         probe a page and report the captcha
    GET  /keys?url=&type=     list every captcha key on a page, ranked
    POST /solve               solve the captcha on one page
    POST /solve/bulk          solve many pages, one verdict each
    POST /solve/stream        server-sent progress events while solving
    POST /solve/bulk/stream   server-sent events, one per finished target
    POST /verify              siteverify a token against the vendor
    GET  /proxy?proxy=        check a proxy tunnel
    POST /proxy               check a proxy tunnel

Run it:
    uvicorn captcha_solver:app --host 127.0.0.1 --port 8080

or with the built-in entry point, which reads the host and the port from
CAPTCHA_SOLVER_HOST and CAPTCHA_SOLVER_PORT:

    python captcha_solver.py
"""

import asyncio
import contextlib
import hashlib
import importlib
import json
import logging
import os
import random
import re
import ssl
import statistics
import threading
import time
from collections import OrderedDict, deque
from collections.abc import AsyncIterator, Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, ClassVar, TypeAlias
from urllib.parse import quote, unquote, urljoin

import requests
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, field_validator
from requests.adapters import HTTPAdapter
from starlette.exceptions import HTTPException as StarletteHTTPException

LOGGER = logging.getLogger("captcha_solver")
if not LOGGER.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    LOGGER.addHandler(_handler)
LOGGER.setLevel(logging.INFO)

ProgressHook: TypeAlias = Callable[[str, dict[str, Any]], None]


class _ProgressScope(threading.local):
    """Progress hooks live on the thread, not on the client.

    Provider clients are pooled and shared between requests, so a hook
    stored on the client would leak one request's events into another
    request's stream. The hook rides on the thread doing the work.
    """

    hook: ProgressHook | None = None


_PROGRESS = _ProgressScope()


def current_progress() -> ProgressHook | None:
    return getattr(_PROGRESS, "hook", None)


@contextlib.contextmanager
def progress_scope(hook: ProgressHook | None) -> Iterator[None]:
    previous = getattr(_PROGRESS, "hook", None)
    _PROGRESS.hook = hook
    try:
        yield
    finally:
        _PROGRESS.hook = previous


DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"
)

CONNECT_TIMEOUT = 3.05
READ_TIMEOUT = 15.0
POOL_MAXSIZE = 64
POLL_MIN = 0.12
POLL_MAX = 0.45
PROBE_TIMEOUT = 8
PROBE_CACHE_TTL_S = 20.0
SITEKEY_CACHE_TTL_S = 600.0
TOKEN_TTL = 120.0
BENCH_HOST = "api.nopecha.com"
BENCH_URL = f"https://{BENCH_HOST}/v1/status"


@dataclass
class CaptchaResult:
    code: str
    valid_until: float


VARIANTS: dict[str, dict[str, str]] = {
    "recaptcha": {
        "family": "recaptcha",
        "endpoint": "/v1/token/recaptcha2",
        "label": "v2 checkbox",
        "token_field": "g-recaptcha-response",
        "enterprise": "0",
    },
    "recaptcha_invisible": {
        "family": "recaptcha",
        "endpoint": "/v1/token/recaptcha2",
        "label": "v2 invisible",
        "token_field": "g-recaptcha-response",
        "enterprise": "0",
    },
    "recaptcha3": {
        "family": "recaptcha",
        "endpoint": "/v1/token/recaptcha3",
        "label": "v3 badge",
        "token_field": "g-recaptcha-response",
        "enterprise": "0",
    },
    "recaptcha_enterprise": {
        "family": "recaptcha",
        "endpoint": "/v1/token/recaptcha2",
        "label": "v2 enterprise",
        "token_field": "g-recaptcha-response",
        "enterprise": "1",
    },
    "recaptcha_enterprise3": {
        "family": "recaptcha",
        "endpoint": "/v1/token/recaptcha3",
        "label": "v3 enterprise",
        "token_field": "g-recaptcha-response",
        "enterprise": "1",
    },
    "hcaptcha": {
        "family": "hcaptcha",
        "endpoint": "/v1/token/hcaptcha",
        "label": "hcaptcha checkbox",
        "token_field": "h-captcha-response",
        "enterprise": "0",
    },
    "hcaptcha_enterprise": {
        "family": "hcaptcha",
        "endpoint": "/v1/token/hcaptcha",
        "label": "hcaptcha enterprise",
        "token_field": "h-captcha-response",
        "enterprise": "1",
    },
    "turnstile": {
        "family": "turnstile",
        "endpoint": "/v1/token/turnstile",
        "label": "turnstile checkbox",
        "token_field": "cf-turnstile-response",
        "enterprise": "0",
    },
}

TYPE_ALIASES: dict[str, str] = {
    "auto": "auto",
    "recaptcha": "recaptcha",
    "recaptchav2": "recaptcha",
    "v2": "recaptcha",
    "box": "recaptcha",
    "checkbox": "recaptcha",
    "invisible": "recaptcha_invisible",
    "recaptchainvisible": "recaptcha_invisible",
    "recaptcha_invisible": "recaptcha_invisible",
    "v2invisible": "recaptcha_invisible",
    "v3": "recaptcha3",
    "recaptchav3": "recaptcha3",
    "recaptcha3": "recaptcha3",
    "enterprise": "recaptcha_enterprise",
    "recaptchaenterprise": "recaptcha_enterprise",
    "v2enterprise": "recaptcha_enterprise",
    "recaptchaenterprise2": "recaptcha_enterprise",
    "enterprise3": "recaptcha_enterprise3",
    "v3enterprise": "recaptcha_enterprise3",
    "recaptchaenterprise3": "recaptcha_enterprise3",
    "hcaptcha": "hcaptcha",
    "hc": "hcaptcha",
    "hcaptchaenterprise": "hcaptcha_enterprise",
    "hcenterprise": "hcaptcha_enterprise",
    "turnstile": "turnstile",
    "cfturnstile": "turnstile",
    "cf": "turnstile",
}

SITEVERIFY_ENDPOINTS: dict[str, str] = {
    "recaptcha": "https://www.google.com/recaptcha/api/siteverify",
    "recaptcha_enterprise": "https://www.google.com/recaptcha/enterprise/siteverify",
    "recaptcha_enterprise3": "https://www.google.com/recaptcha/enterprise/siteverify",
    "hcaptcha": "https://api.hcaptcha.com/siteverify",
    "hcaptcha_enterprise": "https://api.hcaptcha.com/siteverify",
    "turnstile": "https://challenges.cloudflare.com/turnstile/v0/siteverify",
}

SECRET_ENV: dict[str, str] = {
    "recaptcha": "RECAPTCHA_SECRET",
    "hcaptcha": "HCAPTCHA_SECRET",
    "turnstile": "TURNSTILE_SECRET",
}

_FAMILY_NAMES = ("recaptcha", "hcaptcha", "turnstile")


def _alias_key(raw: str | None) -> str:
    key = (raw or "auto").strip().lower()
    return key.replace(" ", "").replace("_", "").replace("-", "")


def normalize_type(raw: str | None) -> str:
    key = _alias_key(raw)
    if key not in TYPE_ALIASES:
        raise ValueError(
            f"unsupported type {raw!r} - use one of: "
            + ", ".join(sorted(set(TYPE_ALIASES)))
        )
    return TYPE_ALIASES[key]


def variant_for_type(raw: str | None) -> str:
    return TYPE_ALIASES.get(_alias_key(raw), "auto")


_TARGET_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?$"
)


def _host_of(url: str) -> str:
    """Pull the host out of a URL, scheme and credentials included."""
    rest = url.split("://", 1)[-1]
    rest = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in rest:
        rest = rest.rsplit("@", 1)[1]
    if rest.startswith("["):
        end = rest.find("]")
        return rest[:end + 1] if end != -1 else rest
    return rest.split(":", 1)[0]


def normalize_target(raw: str, default_scheme: str = "https") -> str:
    text = (raw or "").strip().strip('"').strip("'")
    if not text:
        raise ValueError("empty target")
    if "://" in text:
        host = _host_of(text)
        if host.startswith("["):
            if len(host) < 3:
                raise ValueError(f"cannot read target {raw!r}")
        elif not host or not _TARGET_HOST_RE.match(host):
            raise ValueError(f"cannot read target {raw!r}")
        return text
    if text.startswith("//"):
        return f"{default_scheme}:{text}"
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}(:\d+)?(/.*)?$", text):
        return f"http://{text}"
    if not re.match(r"^[A-Za-z0-9._\-]+(:\d+)?(/.*)?$", text):
        raise ValueError(f"cannot read target {raw!r}")
    host = text.split("/", 1)[0].split(":", 1)[0]
    if not _TARGET_HOST_RE.match(host):
        raise ValueError(f"cannot read target {raw!r}")
    return f"{default_scheme}://{text}"


def load_target_file(path: str, strict: bool = False) -> list[str]:
    targets: list[str] = []
    skipped: list[str] = []
    with open(path, encoding="utf-8-sig") as handle:
        for line_number, line in enumerate(handle, start=1):
            candidate = line.strip()
            if not candidate or candidate.startswith("#"):
                continue
            try:
                targets.append(normalize_target(candidate))
            except ValueError:
                if strict:
                    raise ValueError(
                        f"{path}:{line_number}: cannot read target {candidate!r}"
                    ) from None
                skipped.append(f"{path}:{line_number}: {candidate!r}")
    for entry in skipped:
        LOGGER.warning("skipping unreadable target %s", entry)
    if not targets:
        raise ValueError(f"{path}: no usable targets")
    return targets


def variant_family(variant: str) -> str:
    return VARIANTS.get(variant, {}).get("family", "")


def variant_enterprise(variant: str) -> bool:
    return VARIANTS.get(variant, {}).get("enterprise", "0") == "1"


def variant_endpoint(variant: str) -> str:
    return VARIANTS.get(variant, VARIANTS["recaptcha"])["endpoint"]


def variant_label(variant: str) -> str:
    return VARIANTS.get(variant, {}).get("label", variant)


def variant_token_field(variant: str) -> str:
    return VARIANTS.get(variant, VARIANTS["recaptcha"])["token_field"]


_VARIANT_SIBLINGS: dict[str, tuple[str, ...]] = {
    "recaptcha": ("recaptcha3",),
    "recaptcha_invisible": ("recaptcha3",),
    "recaptcha3": ("recaptcha",),
    "recaptcha_enterprise": ("recaptcha_enterprise3",),
    "recaptcha_enterprise3": ("recaptcha_enterprise",),
    "hcaptcha": ("hcaptcha_enterprise",),
    "hcaptcha_enterprise": ("hcaptcha",),
    "turnstile": (),
}


def variant_ladder(variant: str, enabled: bool = True) -> list[str]:
    first = variant or "recaptcha"
    ladder = [first]
    if not enabled:
        return ladder
    used = {variant_endpoint(first)}
    for sibling in _VARIANT_SIBLINGS.get(first, ()):
        endpoint = variant_endpoint(sibling)
        if endpoint in used:
            continue
        used.add(endpoint)
        ladder.append(sibling)
    return ladder


def resolve_secret(explicit: str | None, variant: str) -> str:
    if explicit and explicit.strip():
        return explicit.strip()
    family = variant_family(variant) or "recaptcha"
    env_name = SECRET_ENV.get(family)
    if env_name:
        value = os.environ.get(env_name, "").strip()
        if value:
            return value
    return ""


_KEY_CACHE: dict[str, tuple[float, str]] = {}
_KEY_CACHE_LOCK = threading.Lock()


def _key_candidates(path: str) -> list[str]:
    candidates = [path]
    if not os.path.isabs(path):
        here = os.path.dirname(os.path.abspath(__file__))
        candidates.append(os.path.join(here, path))
    return candidates


def _key_stamp(path: str) -> float:
    for candidate in _key_candidates(path):
        try:
            return os.path.getmtime(candidate)
        except OSError:
            continue
    return -1.0


def _read_key_file(path: str) -> str:
    for candidate in _key_candidates(path):
        try:
            with open(candidate, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        return line
        except OSError:
            continue
    return ""


def load_provider_key(env_var: str, path: str) -> str:
    """Read a provider key from the environment, then from disk.

    The file is stat'ed on every call and re-read only when its mtime
    moved, so a rotated key is picked up without a restart and a hot path
    never touches the disk twice for the same value.
    """
    key = os.environ.get(env_var, "").strip()
    if key:
        return key
    with _KEY_CACHE_LOCK:
        stamp = _key_stamp(path)
        cached = _KEY_CACHE.get(path)
        if cached is not None and cached[0] == stamp:
            return cached[1]
    value = _read_key_file(path)
    with _KEY_CACHE_LOCK:
        _KEY_CACHE[path] = (_key_stamp(path), value)
    return value


def load_api_key(path: str = "NopechaApiKey.txt") -> str:
    key = load_provider_key("NOPECHA_KEY", path)
    if not key:
        raise RuntimeError("no nopecha api key found (NopechaApiKey.txt)")
    return key


def load_two_captcha_key(path: str = "TwoCaptchaApiKey.txt") -> str:
    key = load_provider_key("TWOCAPTCHA_KEY", path)
    if not key:
        raise RuntimeError(
            "no 2captcha api key found (TwoCaptchaApiKey.txt / TWOCAPTCHA_KEY)")
    return key


def load_dev_mero_key(path: str = "DevMeroApiKey.txt") -> str:
    key = load_provider_key("DEV_MERO_KEY", path)
    if not key:
        raise RuntimeError(
            "no dev-mero api key found (DevMeroApiKey.txt / DEV_MERO_KEY)")
    return key


class StalledJob(RuntimeError):
    pass


class RateLimited(RuntimeError):

    def __init__(self, message: str, retry_after: float = 0.0) -> None:
        super().__init__(message)
        self.retry_after = retry_after


class SitekeyRejected(RuntimeError):

    def __init__(self, message: str, variant: str = "") -> None:
        super().__init__(message)
        self.variant = variant


def retry_after_seconds(response: requests.Response) -> float:
    raw = response.headers.get("Retry-After", "")
    if not raw:
        return 0.0
    try:
        return max(0.0, float(raw))
    except (TypeError, ValueError):
        pass
    try:
        from email.utils import parsedate_to_datetime
        target = parsedate_to_datetime(raw)
        if target.tzinfo is None:
            target = target.replace(tzinfo=UTC)
        delta = (target - datetime.now(UTC)).total_seconds()
        return max(0.0, delta)
    except Exception:
        return 0.0


def percentile(ordered: list[float], pct: float) -> float:
    if not ordered:
        return 0.0
    if len(ordered) == 1:
        return ordered[0]
    rank = (len(ordered) - 1) * (pct / 100.0)
    low = int(rank)
    high = min(low + 1, len(ordered) - 1)
    weight = rank - low
    return ordered[low] * (1 - weight) + ordered[high] * weight


def summarize(samples: list[float]) -> dict[str, Any]:
    if not samples:
        return {"count": 0}
    ordered = sorted(samples)
    return {
        "count": len(ordered),
        "avg_ms": round(statistics.fmean(ordered), 2),
        "min_ms": round(ordered[0], 2),
        "max_ms": round(ordered[-1], 2),
        "p50_ms": round(percentile(ordered, 50), 2),
        "p95_ms": round(percentile(ordered, 95), 2),
    }



class Metrics:

    def __init__(self) -> None:
        self._samples: dict[str, deque[float]] = {}
        self._counters: dict[str, int] = {}
        self._notes: dict[str, Any] = {}
        self._lock = threading.Lock()
        self.started = time.time()

    def record(self, name: str, value_ms: float) -> None:
        with self._lock:
            window = self._samples.get(name)
            if window is None:
                window = deque(maxlen=2000)
                self._samples[name] = window
            window.append(value_ms)

    def bump(self, name: str, amount: int = 1) -> None:
        with self._lock:
            self._counters[name] = self._counters.get(name, 0) + amount

    def note(self, name: str, value: Any) -> None:
        with self._lock:
            self._notes[name] = value

    def counters_snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(self._counters)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            counters = dict(self._counters)
            notes = dict(self._notes)
            windows = {name: summarize(list(samples))
                       for name, samples in self._samples.items()}
        return {
            "uptime_s": round(time.time() - self.started, 1),
            "windows": windows,
            "counters": counters,
            "notes": notes,
        }


METRICS = Metrics()


class RateLimitGate:

    BASE_COOLDOWN = 30.0
    MAX_COOLDOWN = 300.0

    def __init__(self) -> None:
        self._until = 0.0
        self._strikes = 0
        self._lock = threading.Lock()

    def remaining(self) -> float:
        with self._lock:
            return max(0.0, self._until - time.time())

    def is_open(self) -> bool:
        return self.remaining() > 0.0

    def strike(self, retry_after: float = 0.0) -> float:
        with self._lock:
            self._strikes += 1
            backoff = self.BASE_COOLDOWN * (2 ** min(self._strikes - 1, 4))
            cooldown = max(retry_after, backoff)
            self._until = time.time() + min(cooldown, self.MAX_COOLDOWN)
            return max(0.0, self._until - time.time())

    def clear(self) -> None:
        with self._lock:
            self._strikes = 0
            self._until = 0.0

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "cooling_down": self._until > time.time(),
                "remaining_s": round(max(0.0, self._until - time.time()), 1),
                "strikes": self._strikes,
            }


RATE_GATE = RateLimitGate()

_GATES: dict[str, RateLimitGate] = {}
_GATES_LOCK = threading.Lock()


def rate_gate(scope: str) -> RateLimitGate:
    """One cooldown gate per provider account, so a 429 on one key never
    blocks traffic routed through another."""
    with _GATES_LOCK:
        gate = _GATES.get(scope)
        if gate is None:
            gate = RateLimitGate()
            _GATES[scope] = gate
        return gate


def gate_snapshot() -> dict[str, Any]:
    with _GATES_LOCK:
        gates = dict(_GATES)
    payload = {name: gate.status() for name, gate in gates.items()}
    payload["default"] = RATE_GATE.status()
    return payload


class TTLCache:

    def __init__(self, ttl: float, max_entries: int = 256) -> None:
        self.ttl = ttl
        self.max_entries = max_entries
        self._entries: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, key: str) -> Any | None:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                self.misses += 1
                return None
            stamp, payload = entry
            if time.time() - stamp > self.ttl:
                del self._entries[key]
                self.misses += 1
                return None
            self._entries.move_to_end(key)
            self.hits += 1
            return payload

    def put(self, key: str, payload: Any) -> None:
        with self._lock:
            self._entries[key] = (time.time(), payload)
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "entries": len(self._entries),
                "hits": self.hits,
                "misses": self.misses,
                "ttl_s": self.ttl,
            }


PROBE_CACHE = TTLCache(PROBE_CACHE_TTL_S)
SITEKEY_CACHE = TTLCache(SITEKEY_CACHE_TTL_S)

_SESSION_LOCK = threading.Lock()
_SHARED_SESSION: requests.Session | None = None


def accept_encoding() -> str:
    encodings = ["gzip", "deflate"]
    for module in ("brotli", "brotlicffi"):
        try:
            importlib.import_module(module)
        except ImportError:
            continue
        encodings.append("br")
        break
    return ", ".join(encodings)


def shared_session() -> requests.Session:
    global _SHARED_SESSION
    with _SESSION_LOCK:
        if _SHARED_SESSION is None:
            session = requests.Session()
            adapter = HTTPAdapter(
                pool_connections=16, pool_maxsize=POOL_MAXSIZE,
                max_retries=0, pool_block=True)
            session.mount("http://", adapter)
            session.mount("https://", adapter)
            session.headers.update({
                "user-agent": DEFAULT_UA,
                "accept": ("text/html,application/xhtml+xml,application/xml"
                           ";q=0.9,image/avif,image/webp,*/*;q=0.8"),
                "accept-language": "en-US,en;q=0.9",
                "accept-encoding": accept_encoding(),
                "connection": "keep-alive",
            })
            _SHARED_SESSION = session
        return _SHARED_SESSION


def slim_report(report: dict[str, Any]) -> dict[str, Any]:
    trimmed = {k: v for k, v in report.items() if k != "html"}
    if report.get("type") == "turnstile":
        trimmed["html"] = report.get("html") or ""
    return trimmed


def build_ssl_context(tls_version: str = "1.3") -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    if tls_version == "1.3":
        context.minimum_version = ssl.TLSVersion.TLSv1_3
    elif tls_version == "1.2":
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.maximum_version = ssl.TLSVersion.TLSv1_2
    return context


class TLSAdapter(HTTPAdapter):
    """HTTPAdapter that pins a TLS floor on the connection pool.

    The negotiated version is read back off the live socket after the
    response lands, so no urllib3 private API is monkeypatched here.
    """

    def __init__(self, ssl_context: ssl.SSLContext | None = None,
                 **kwargs: Any) -> None:
        self.ssl_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, connections: int, maxsize: int,
                         block: bool = False, **pool_kwargs: Any) -> None:
        if self.ssl_context is not None:
            pool_kwargs["ssl_context"] = self.ssl_context
        super().init_poolmanager(connections, maxsize, block=block,
                                 **pool_kwargs)


def negotiated_tls_version(response: requests.Response) -> str:
    try:
        connection = getattr(response.raw, "connection", None)
        sock = getattr(connection, "sock", None)
        if sock is not None:
            return sock.version() or "unknown"
    except Exception:
        pass
    return "unknown"


def record_tls_version(response: requests.Response) -> None:
    version = negotiated_tls_version(response)
    if version and version != "unknown":
        METRICS.note("tls_version", version)


_PROXY_SCHEME_RE = re.compile(r"^(https?|socks4a?|socks5h?)://", re.I)

_PROXY_SCHEME_ALIASES = {
    "socks4a": "socks4",
    "socks5h": "socks5",
}


def parse_proxy(raw: str, scheme: str | None = None) -> dict[str, Any]:
    value = (raw or "").strip()
    if not value:
        raise ValueError("empty proxy")

    parsed_scheme = None
    match = _PROXY_SCHEME_RE.match(value)
    if match:
        parsed_scheme = match.group(1).lower()
        value = value[match.end():]
    elif "://" in value:
        scheme_text = value.split("://", 1)[0]
        raise ValueError(f"unsupported proxy scheme {scheme_text!r}")

    if scheme:
        parsed_scheme = scheme.strip().lower()
    if parsed_scheme:
        parsed_scheme = _PROXY_SCHEME_ALIASES.get(parsed_scheme, parsed_scheme)
        if parsed_scheme not in ("http", "https", "socks4", "socks5"):
            raise ValueError(f"unsupported proxy scheme {parsed_scheme!r}")
    else:
        parsed_scheme = "http"

    username = ""
    password = ""
    if "@" in value:
        auth, _, value = value.rpartition("@")
        username, _, password = auth.partition(":")
        username = unquote(username)
        password = unquote(password)

    parts = value.split(":")
    if len(parts) >= 3:
        host = parts[0].strip()
        port_text = parts[1].strip()
        if not username:
            username = parts[2].strip()
            password = password or ":".join(parts[3:])
    elif len(parts) == 2:
        host, port_text = parts[0].strip(), parts[1].strip()
    else:
        raise ValueError(f"proxy {raw!r} has no port")

    try:
        port = int(port_text)
    except ValueError:
        raise ValueError(
            f"proxy {raw!r} has a non-numeric port {port_text!r}") from None
    if not 0 < port < 65536:
        raise ValueError(f"proxy {raw!r} has an out-of-range port {port}")
    if not host:
        raise ValueError(f"proxy {raw!r} has no host")

    payload = {"scheme": parsed_scheme, "host": host, "port": port}
    if username:
        payload["username"] = username
        payload["password"] = password
    return payload


def proxy_url(payload: dict[str, Any]) -> str:
    creds = ""
    if payload.get("username"):
        creds = (f"{quote(payload['username'], safe='')}:"
                 f"{quote(payload.get('password', ''), safe='')}@")
    return f"{payload['scheme']}://{creds}{payload['host']}:{payload['port']}"


def probe_proxy(payload: dict[str, Any], timeout: int = 8,
                api_key: str | None = None) -> tuple[bool, str]:
    url = proxy_url(payload)
    proxies = {"http": url, "https": url}
    headers = {"Accept": "application/json"}
    key = (api_key or "").strip()
    if not key:
        try:
            key = load_api_key()
        except Exception:
            key = ""
    if key:
        headers["Authorization"] = f"Basic {key}"

    try:
        resp = requests.get(BENCH_URL, proxies=proxies, headers=headers,
                             timeout=timeout)
        if resp.status_code == 200:
            return True, "https tunnel ok"
        if resp.headers.get("content-type", "").startswith("application/json"):
            return True, f"tunnel ok (HTTP {resp.status_code} from upstream)"
        return False, f"HTTP {resp.status_code} through proxy"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"


_SITEKEY_IN_URL = re.compile(r"[?&]k=([0-9A-Za-z_-]{20,64})")

_SITEKEY_ATTR = re.compile(
    r"""data-sitekey\s*=\s*["']([0-9A-Za-z_-]{20,64})["']""", re.I
)

_SITEKEY_JS = re.compile(
    r"""(?:sitekey|siteKey|k)\s*[:=]\s*["']([0-9A-Za-z_-]{20,64})["']""", re.I
)

_SITEKEY_JSON = re.compile(
    r"""["']sitekey["']\s*:\s*["']([0-9A-Za-z_-]{20,64})["']""", re.I
)

_NAMED_SITEKEY = re.compile(
    r"""["']?(site_?key(?:[_-]?v[23])?|grecaptcha_?site_?key|"""
    r"""recaptcha_?site_?key|captcha_?site_?key|google_?site_?key)"""
    r"""["']?\s*[:=]\s*["']([0-9A-Za-z_-]{20,64})["']""",
    re.I,
)

_RENDER_PARAM_KEY = re.compile(r"""[?&]render=([0-9A-Za-z_-]{20,64})""")

_INVISIBLE_ATTR = re.compile(r"""data-size\s*=\s*["']invisible["']""", re.I)

_INVISIBLE_CONFIG = re.compile(r"""size\s*[:=]\s*["']invisible["']""", re.I)

_VISIBLE_ATTR = re.compile(r"""data-size\s*=\s*["']visible["']""", re.I)

_RENDER_CALL = re.compile(
    r"""grecaptcha\.(?:render|execute)|hcaptcha\.render|turnstile\.render""",
    re.I,
)

_RECAPTCHA_URL = re.compile(
    r"""https?://[^\s"'<>\\]*?(?:google\.com|recaptcha\.net|gstatic\.com)"""
    r"""[^\s"'<>\\]*?recaptcha[^\s"'<>\\]*""",
    re.I,
)

_SCRIPT_SRC = re.compile(
    r"""<script[^>]+src\s*=\s*["']([^"']+\.js[^"']*)["']""", re.I
)

_V3_EXECUTE = re.compile(r"""grecaptcha\s*\.\s*execute\s*\(""", re.I)

_V3_EXECUTE_SITEKEY = re.compile(
    r"""grecaptcha\s*\.\s*execute\s*\(\s*["']([0-9A-Za-z_-]{20,64})["']""",
    re.I,
)

_RENDER_PARAM_V3 = re.compile(r"""[?&]render=([0-9A-Za-z_-]{20,64})""")

_CAPTCHA_ACTION_FIELD = re.compile(
    r"""data-recaptcha-action-field-name\s*=\s*["']([^"']+)["']""", re.I)

_CAPTCHA_RESPONSE_FIELD = re.compile(
    r"""data-recaptcha-response-field-name\s*=\s*["']([^"']+)["']""", re.I)

_INPUT_TAG = re.compile(r"""<input\b[^>]*>""", re.I)

_ATTR_NAME = re.compile(r"""\bname\s*=\s*["']([^"']+)["']""", re.I)

_ATTR_VALUE = re.compile(r"""\bvalue\s*=\s*["']([^"']*)["']""", re.I)

_ACTION_JS_LITERAL = re.compile(
    r"""action\s*:\s*["']([A-Za-z0-9_\-]{2,40})["']""", re.I)

_JS_RESPONSE_FIELD_DEFAULT = re.compile(
    r"""recaptchaResponseFieldName\s*=\s*["']([^"']+)["']""", re.I)

_JS_ACTION_FIELD_DEFAULT = re.compile(
    r"""recaptchaActionFieldName\s*=\s*["']([^"']+)["']""", re.I)

_NAME_CAPTCHA_ACTION = re.compile(r"""captcha[_\-]?action""", re.I)

_NAME_CAPTCHA_RESPONSE = re.compile(r"""captcha[_\-]?response""", re.I)

_HCAPTCHA_EVIDENCE = re.compile(
    r"""hcaptcha\.com|hcaptcha\.net|js\.hcaptcha|h-captcha""", re.I)

_HCAPTCHA_UUID = (
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)

_HCAPTCHA_SITEKEY_ATTR = re.compile(
    rf"""data-sitekey\s*=\s*["']({_HCAPTCHA_UUID})["']""", re.I
)

_HCAPTCHA_SITEKEY_JS = re.compile(
    rf"""(?:sitekey|siteKey)\s*[:=]\s*["']({_HCAPTCHA_UUID})["']""", re.I
)

_HCAPTCHA_SITEKEY_JSON = re.compile(
    rf"""["']sitekey["']\s*:\s*["']({_HCAPTCHA_UUID})["']""", re.I
)

_HCAPTCHA_SITEKEY_URL = re.compile(
    rf"""[?&](?:sitekey|render)=({_HCAPTCHA_UUID})""", re.I
)

_HCAPTCHA_UUID_ANY = re.compile(_HCAPTCHA_UUID)

_HCAPTCHA_URL = re.compile(
    r"""https?://[^\s"'<>\\]*?hcaptcha[^\s"'<>\\]*""", re.I
)

_TURNSTILE_SITEKEY = re.compile(
    r"""data-sitekey\s*=\s*["']((?:0x4|[123]x)[0-9A-Za-z_-]{16,64})["']""",
    re.I,
)

_TURNSTILE_URL = re.compile(
    r"""https?://[^\s"'<>\\]*?challenges\.cloudflare\.com[^\s"'<>\\]*""", re.I
)

_TURNSTILE_ATTR = re.compile(
    r"""data-(action|cdata|chl-page-data)\s*=\s*["']([^"']*)["']""", re.I)

_TURNSTILE_JS_OPTION = re.compile(
    r"""(?P<key>action|cData|chlPageData)\s*:\s*["'](?P<value>[^"']{1,256})["']""",
    re.I)

_TURNSTILE_RENDER_BLOCK = re.compile(
    r"""turnstile\.(?:render|execute)\s*\(\s*["'][^"']*["']\s*,\s*\{(?P<body>.{0,6000}?)\}""",
    re.I | re.S)

_TURNSTILE_SITEKEY_JS = re.compile(
    r"""sitekey\s*:\s*["'](?P<key>0x[0-9A-Za-z_-]{10,64})["']""", re.I)

_UUID_ONLY = re.compile(rf"^{_HCAPTCHA_UUID}$", re.I)

_SITEKEY_RECAPTCHA = re.compile(r"^[0-9A-Za-z_-]{40}$")
_SITEKEY_TURNSTILE = re.compile(r"^(?:0x4|[123]x)[0-9A-Za-z_-]{10,64}$")

_HCAPTCHA_RQDATA = re.compile(
    r"""(?:rqdata|data-rqdata)["']?\s*[:=]\s*["']([^"']{8,2000})["']""",
    re.I,
)

_HCAPTCHA_HOST = re.compile(
    r"""hcaptcha\.com/1/api\.js[^"']*?[?&]host=([A-Za-z0-9.\-]{3,120})""",
    re.I,
)

_HCAPTCHA_ENTERPRISE_ATTR = re.compile(
    r"""data-enterprise\s*=\s*["']?1""", re.I)

_TURNSTILE_APPEARANCE = re.compile(
    r"""data-appearance\s*=\s*["']([a-z\-]{3,32})["']""", re.I)

_TURNSTILE_SIZE = re.compile(
    r"""data-size\s*=\s*["']([a-z\-]{3,32})["']""", re.I)

_TURNSTILE_MODE = re.compile(
    r"""mode\s*:\s*["'](non-interactive|interaction-only|invisible)["']""",
    re.I)

_TURNSTILE_APPEARANCE_JS = re.compile(
    r"""appearance\s*:\s*["'](always|execute|interaction-only)["']""", re.I)

_V3_EXECUTE_ACTION = re.compile(
    r"""grecaptcha\s*\.\s*execute\s*\(\s*[^,]{0,240}?,\s*\{[^{}]{0,600}?"""
    r"""action\s*:\s*["']([A-Za-z0-9_\-]{2,40})["']""",
    re.I | re.S,
)

_RENDER_PARAM_ACTION = re.compile(
    r"""[?&]action=([A-Za-z0-9_\-]{2,40})""", re.I)

_GRECAPTCHA_RENDER_CALL = re.compile(
    r"""grecaptcha\s*\.\s*render\s*\(""", re.I)


def _looks_like_uuid(value: str) -> bool:
    return bool(_UUID_ONLY.match(value or ""))


def classify_sitekey(key: str) -> str:
    value = (key or "").strip()
    if not value:
        return "unknown"
    if _looks_like_uuid(value):
        return "hcaptcha"
    if _SITEKEY_TURNSTILE.match(value):
        return "turnstile"
    if _SITEKEY_RECAPTCHA.match(value):
        return "recaptcha"
    return "unknown"


def validate_sitekey(key: str, family: str) -> str:
    value = (key or "").strip()
    if not value:
        return "sitekey is empty"
    shape = classify_sitekey(value)
    expected = family if family in _FAMILY_NAMES else ""
    if expected and shape != "unknown" and shape != expected:
        return (
            f"sitekey {value!r} is a {shape} key, but {expected} was requested - "
            f"Nopecha would reject it upstream as 'Invalid reCAPTCHA sitekey "
            f"pattern'. Use type={shape} instead."
        )
    return ""


def diagnose_sitekey_rejection(key: str, family: str,
                               provider_message: str = "") -> str:
    value = (key or "").strip()
    shape = classify_sitekey(value)
    expected = family if family in _FAMILY_NAMES else "recaptcha"
    hints = []
    if shape == "unknown":
        hints.append(
            f"the key is {len(value)} characters - a reCAPTCHA key is exactly "
            f"40 characters of [A-Za-z0-9_-]. A truncated or wrong value "
            f"usually comes from a regex that matched the wrong string on "
            f"the page."
        )
    elif shape != expected:
        hints.append(
            f"the key is a {shape} key, so it belongs to the {shape} "
            f"endpoint, not {expected}. Pass type={shape}."
        )
    else:
        hints.append(
            f"the key has the correct {shape} shape, so the rejection is "
            f"about something else - the sitekey may be revoked, or the "
            f"page URL does not match the domain the key was issued for."
        )
    if provider_message:
        hints.append(f"provider said: {provider_message}")
    return "Nopecha rejected the sitekey - " + " ".join(hints)


def extract_sitekeys(html: str) -> list[str]:
    found = []
    for pattern in (_SITEKEY_IN_URL, _SITEKEY_ATTR, _SITEKEY_JS, _SITEKEY_JSON):
        for match in pattern.finditer(html or ""):
            key = match.group(1)
            if _looks_like_uuid(key):
                continue
            if _SITEKEY_TURNSTILE.match(key):
                continue
            if key not in found:
                found.append(key)
    return found



def extract_named_sitekeys(html: str) -> list[dict[str, str]]:
    out = []
    for match in _NAMED_SITEKEY.finditer(html or ""):
        name, key = match.group(1), match.group(2)
        if _looks_like_uuid(key) or _SITEKEY_TURNSTILE.match(key):
            continue
        variant = "recaptcha"
        if re.search(r"v3", name, re.I):
            variant = "recaptcha3"
        elif re.search(r"v2", name, re.I):
            variant = "recaptcha"
        if not any(item["key"] == key for item in out):
            out.append({"key": key, "variant": variant, "name": name})
    return out


def extract_hcaptcha_sitekeys(html: str) -> list[str]:
    found = []
    for pattern in (_HCAPTCHA_SITEKEY_ATTR, _HCAPTCHA_SITEKEY_JS,
                    _HCAPTCHA_SITEKEY_JSON, _HCAPTCHA_SITEKEY_URL):
        for match in pattern.finditer(html or ""):
            key = match.group(1)
            if key not in found:
                found.append(key)
    if not found and html and _HCAPTCHA_EVIDENCE.search(html):
        loose = _HCAPTCHA_UUID_ANY.search(html)
        if loose:
            found.append(loose.group(0))
    return found



def extract_turnstile_sitekeys(html: str) -> list[str]:
    found = []
    for match in _TURNSTILE_SITEKEY.finditer(html or ""):
        key = match.group(1)
        if key not in found:
            found.append(key)
    for match in _TURNSTILE_SITEKEY_JS.finditer(html or ""):
        key = match.group("key")
        if key not in found:
            found.append(key)
    return found



def extract_turnstile_options(html: str) -> dict[str, str | None]:
    body = html or ""
    options: dict[str, str | None] = {
        "action": None,
        "cData": None,
        "chlPageData": None,
    }

    for match in _TURNSTILE_ATTR.finditer(body):
        name = match.group(1).lower()
        value = match.group(2).strip()
        if not value:
            continue
        if name == "action" and not options["action"]:
            options["action"] = value
        elif name == "cdata" and not options["cData"]:
            options["cData"] = value
        elif name == "chl-page-data" and not options["chlPageData"]:
            options["chlPageData"] = value

    block = _TURNSTILE_RENDER_BLOCK.search(body)
    if block:
        scope = block.group("body")
    elif _TURNSTILE_URL.search(body):
        scope = body
    else:
        return options

    for match in _TURNSTILE_JS_OPTION.finditer(scope):
        key = match.group("key").lower()
        value = match.group("value").strip()
        if not value:
            continue
        if key == "action" and not options["action"]:
            options["action"] = value
        elif key == "cdata" and not options["cData"]:
            options["cData"] = value
        elif key == "chlpagedata" and not options["chlPageData"]:
            options["chlPageData"] = value

    return options


def extract_hcaptcha_options(html: str) -> dict[str, Any]:
    body = html or ""
    options: dict[str, Any] = {
        "rqdata": None,
        "host": None,
        "enterprise": bool(_HCAPTCHA_ENTERPRISE_ATTR.search(body)),
    }

    match = _HCAPTCHA_RQDATA.search(body)
    if match:
        options["rqdata"] = match.group(1).strip()

    host = _HCAPTCHA_HOST.search(body)
    if host:
        options["host"] = host.group(1).strip()

    return options


def extract_turnstile_widget(html: str) -> dict[str, str | None]:
    body = html or ""
    widget: dict[str, str | None] = {
        "appearance": None,
        "size": None,
        "mode": None,
    }

    match = _TURNSTILE_APPEARANCE.search(body)
    if match:
        widget["appearance"] = match.group(1).lower()

    match = _TURNSTILE_SIZE.search(body)
    if match:
        widget["size"] = match.group(1).lower()

    match = _TURNSTILE_MODE.search(body)
    if match:
        widget["mode"] = match.group(1).lower()

    if widget["mode"] is None:
        match = _TURNSTILE_APPEARANCE_JS.search(body)
        if match:
            widget["appearance"] = match.group(1).lower()

    return widget


def turnstile_widget_label(html: str) -> str:
    info = extract_turnstile_widget(html)
    size = info.get("size") or ""
    mode = info.get("mode") or ""
    appearance = info.get("appearance") or ""
    if size == "invisible" or mode == "invisible":
        return "invisible"
    if mode == "non-interactive" or size == "flexible":
        return "non-interactive"
    if appearance == "interaction-only":
        return "checkbox"
    return "checkbox"


def is_invisible(html: str) -> bool:
    body = html or ""
    if _INVISIBLE_ATTR.search(body):
        return True
    if _VISIBLE_ATTR.search(body):
        return False
    return bool(_INVISIBLE_CONFIG.search(body)
                and _RENDER_CALL.search(body))


_ENTERPRISE_RECAPTCHA = re.compile(
    r"recaptcha/enterprise\.js|grecaptcha\.enterprise|enterprise\.js"
    r"\?render=|recaptcha/enterprise", re.I)
_ENTERPRISE_HCAPTCHA = re.compile(
    r"hcaptcha\.com/1/api\.js[^'\"]*enterprise|hcaptcha\.com/1/api\.js"
    r"[^'\"]*&enterprise", re.I)
_ENTERPRISE_TURNSTILE = re.compile(
    r"challenges\.cloudflare\.com/turnstile[^'\"]*enterprise", re.I)

_ENTERPRISE_NEAR_CAPTCHA = re.compile(
    r"(?:recaptcha|hcaptcha|grecaptcha|hcaptcha\.com)[^\"'<>]{0,160}enterprise"
    r"|enterprise[^\"'<>]{0,160}(?:recaptcha|hcaptcha|grecaptcha)", re.I)


def detect_enterprise(html: str) -> bool:
    body = html or ""
    if _ENTERPRISE_TURNSTILE.search(body):
        return False
    if _ENTERPRISE_RECAPTCHA.search(body):
        return True
    if _ENTERPRISE_HCAPTCHA.search(body):
        return True
    if _HCAPTCHA_ENTERPRISE_ATTR.search(body):
        return True
    if "grecaptcha.enterprise" in body:
        return True
    return bool(_ENTERPRISE_NEAR_CAPTCHA.search(body))



def extract_recaptcha_urls(html: str, base_url: str = "") -> list[str]:
    urls = []
    for match in _RECAPTCHA_URL.finditer(html or ""):
        url = match.group(0).rstrip("),;")
        if base_url:
            url = urljoin(base_url, url)
        if url not in urls:
            urls.append(url)
    return urls


def extract_hcaptcha_urls(html: str, base_url: str = "") -> list[str]:
    urls = []
    for match in _HCAPTCHA_URL.finditer(html or ""):
        url = match.group(0).rstrip("),;")
        if base_url:
            url = urljoin(base_url, url)
        if url not in urls:
            urls.append(url)
    return urls


def detect_recaptcha_profile(html: str) -> dict[str, Any]:
    body = html or ""
    v3 = bool(_V3_EXECUTE.search(body)) or (
        bool(_RENDER_PARAM_V3.search(body))
        and not _GRECAPTCHA_RENDER_CALL.search(body)
    )
    invisible = is_invisible(body)

    action = None
    response_fields: list[str] = []
    action_field = None

    declared_action_field = _CAPTCHA_ACTION_FIELD.search(body)
    if declared_action_field:
        action_field = declared_action_field.group(1)

    for tag in _INPUT_TAG.finditer(body):
        name_match = _ATTR_NAME.search(tag.group(0))
        if not name_match:
            continue
        name = name_match.group(1)
        value_match = _ATTR_VALUE.search(tag.group(0))
        value = value_match.group(1) if value_match else ""
        if action_field and name == action_field:
            action = value or action
        elif _NAME_CAPTCHA_ACTION.search(name):
            action_field = action_field or name
            if value:
                action = value
        if _NAME_CAPTCHA_RESPONSE.search(name) and name not in response_fields:
            response_fields.append(name)

    declared_response_field = _CAPTCHA_RESPONSE_FIELD.search(body)
    js_response_default = _JS_RESPONSE_FIELD_DEFAULT.search(body)
    js_action_default = _JS_ACTION_FIELD_DEFAULT.search(body)
    if declared_response_field:
        response_field = declared_response_field.group(1)
    elif response_fields:
        response_field = response_fields[0]
    elif js_response_default:
        response_field = js_response_default.group(1)
    else:
        response_field = "g-recaptcha-response"

    if not action:
        literal = _V3_EXECUTE_ACTION.search(body)
        if literal:
            action = literal.group(1)

    if not action:
        literal = _ACTION_JS_LITERAL.search(body)
        if literal:
            action = literal.group(1)

    if not action and v3:
        literal = _RENDER_PARAM_ACTION.search(body)
        if literal:
            action = literal.group(1)

    if not action_field and js_action_default:
        action_field = js_action_default.group(1)

    if v3:
        variant = "recaptcha3"
        widget = "badge"
    elif invisible:
        variant = "recaptcha_invisible"
        widget = "invisible"
    else:
        variant = "recaptcha"
        widget = "checkbox"

    return {
        "variant": variant,
        "widget": widget,
        "is_v3": v3,
        "is_invisible": invisible,
        "action": action,
        "action_field": action_field or "gRecaptchaAction",
        "response_field": response_field,
    }


def collect_sitekey_candidates(html: str) -> list[dict[str, Any]]:
    candidates = []
    seen = set()

    def add(key: str, variant: str, name: str, source: str) -> None:
        if not key or key in seen:
            return
        if _looks_like_uuid(key):
            variant, name = "hcaptcha", name or "hcaptcha"
        elif _SITEKEY_TURNSTILE.match(key):
            variant, name = "turnstile", name or "turnstile"
        seen.add(key)
        candidates.append({
            "key": key,
            "variant": variant,
            "name": name,
            "source": source,
            "shape": classify_sitekey(key),
        })

    for item in extract_named_sitekeys(html or ""):
        add(item["key"], item["variant"], item["name"], "named")

    render_keys = set()
    for match in _RENDER_PARAM_KEY.finditer(html or ""):
        render_keys.add(match.group(1))
        add(match.group(1), "recaptcha3", "render", "render-param")

    for match in _RENDER_PARAM_V3.finditer(html or ""):
        render_keys.add(match.group(1))
        add(match.group(1), "recaptcha3", "render", "render-param")

    for match in _V3_EXECUTE_SITEKEY.finditer(html or ""):
        add(match.group(1), "recaptcha3", "execute", "v3-execute")

    for key in extract_sitekeys(html or ""):
        add(key, "recaptcha", "sitekey", "generic")

    for key in extract_hcaptcha_sitekeys(html or ""):
        add(key, "hcaptcha", "hcaptcha", "hcaptcha")

    turnstile = extract_turnstile_sitekeys(html or "")
    if turnstile:
        add(turnstile[0], "turnstile", "turnstile", "turnstile")

    if _V3_EXECUTE.search(html or ""):
        for item in candidates:
            if item["shape"] == "recaptcha" and item["variant"] == "recaptcha":
                item["variant"] = "recaptcha3"
    elif render_keys:
        for item in candidates:
            if item["key"] in render_keys and item["variant"] == "recaptcha":
                item["variant"] = "recaptcha3"

    return candidates


def rank_candidates(candidates: list[dict[str, Any]],
                   requested_type: str = "auto") -> list[dict[str, Any]]:
    wanted = variant_for_type(requested_type)
    wanted_family = variant_family(wanted)
    order = {"named": 0, "render-param": 1, "generic": 2,
             "hcaptcha": 3, "turnstile": 4}

    def rank(item):
        variant = item.get("variant") or "recaptcha"
        family = variant_family(variant)
        if wanted == "auto":
            return (0 if family == "recaptcha" else 1, 0,
                    order.get(item.get("source"), 5))
        exact = 0 if variant == wanted else 1
        family_match = 0 if family == wanted_family else 1
        return (family_match, exact, order.get(item.get("source"), 5))

    return sorted(candidates, key=rank)


def pick_sitekey(candidates: list[dict[str, Any]],
                 requested_type: str = "auto") -> dict[str, Any] | None:
    if not candidates:
        return None
    ranked = rank_candidates(candidates, requested_type)
    return ranked[0] if ranked else None


class BaseSolver:
    """The surface every upstream provider implements.

    `solve` takes the same arguments everywhere, so the fallback ladder in
    `solve_captcha` can walk providers without knowing which one it holds.
    """

    name: str = "base"

    def __init__(self, api_key: str, timeout: int = 180) -> None:
        self.api_key = (api_key or "").strip()
        self.timeout = timeout
        self.last_submit_ms = 0.0
        self.last_wait_ms = 0.0

    def emit(self, stage: str, payload: dict[str, Any] | None = None) -> None:
        """Fire a progress event. A broken hook never breaks the solve."""
        hook = current_progress()
        if hook is None:
            return
        try:
            hook(stage, payload or {})
        except Exception:
            LOGGER.debug("progress hook raised", exc_info=True)

    def solve(self, variant: str, site_key: str, page_url: str,
              action: str | None = None, score: float | None = None,
              theme: str | None = None, s_data: str | None = None,
              rqdata: str | None = None, host: str | None = None,
              is_enterprise: bool = False, c_data: str | None = None,
              chl_page_data: str | None = None, proxy: Any | None = None,
              proxy_type: str = "http", user_agent: str | None = None,
              budget: float | None = None) -> CaptchaResult:
        raise NotImplementedError(f"{type(self).__name__}.solve")

    def balance(self) -> float:
        raise NotImplementedError(f"{type(self).__name__}.balance")

    def status(self) -> dict[str, Any]:
        return {"provider": self.name, "credit": None}


class NopechaSolver(BaseSolver):

    BASE_URL = "https://api.nopecha.com"

    TURNSTILE_JOB_WINDOW = 30.0
    TURNSTILE_MIN_WINDOW = 15.0
    TURNSTILE_BUDGET_FLOOR = 20.0

    def __init__(self, api_key: str, timeout: int = 180,
                 stall_timeout: float = 0.0,
                 poll_min: float = POLL_MIN, poll_max: float = POLL_MAX,
                 tls_version: str = "1.3",
                 cancel: threading.Event | None = None,
                 gate: RateLimitGate | None = None) -> None:
        super().__init__(api_key, timeout=timeout)
        self.stall_timeout = stall_timeout
        self.poll_min = poll_min
        self.poll_max = poll_max
        self.tls_version = tls_version
        self.cancel = cancel
        self.gate = gate if gate is not None else rate_gate("nopecha")
        self.session = requests.Session()
        adapter = TLSAdapter(
            ssl_context=build_ssl_context(tls_version),
            pool_connections=4,
            pool_maxsize=POOL_MAXSIZE,
            max_retries=0,
            pool_block=True,
        )
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)
        self.session.headers.update({"Accept": "application/json"})

    @property
    def stats(self) -> dict[str, int]:
        counters = METRICS.counters_snapshot()
        return {key: counters.get(key, 0) for key in
                ("jobs", "stalls", "polls", "rate_limited")}

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Basic {self.api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    @staticmethod
    def _parse(resp: requests.Response) -> dict[str, Any]:
        try:
            return resp.json()
        except ValueError as exc:
            raise RuntimeError(
                f"Nopecha returned non-JSON (HTTP {resp.status_code}): "
                f"{resp.text[:200]}"
            ) from exc

    @staticmethod
    def _proxy_payload(proxy: str, proxy_type: str) -> dict[str, Any]:
        scheme = (proxy_type or "http").lower()
        if scheme in ("socks4a", "socks5h"):
            scheme = scheme.rstrip("a").rstrip("h") or scheme[:6]
        auth = ""
        hostport = proxy
        if "@" in proxy:
            creds, hostport = proxy.rsplit("@", 1)
            auth = creds
        host, _, port = hostport.rpartition(":")
        if not host:
            host, port = hostport, "80"
        payload = {
            "scheme": scheme,
            "host": host,
            "port": int(port),
        }
        if auth and ":" in auth:
            user, password = auth.split(":", 1)
            payload["username"] = user
            payload["password"] = password
        return payload

    def status(self) -> dict[str, Any]:
        started = time.perf_counter()
        resp = self.session.get(
            f"{self.BASE_URL}/v1/status",
            headers=self._headers(),
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
        )
        METRICS.record("status", (time.perf_counter() - started) * 1000)
        record_tls_version(resp)
        return self._parse(resp)

    def balance(self) -> float:
        data = self.status()
        if "credit" not in data:
            raise RuntimeError(f"Nopecha status failed: {data}")
        return float(data["credit"])

    SUBMIT_ATTEMPTS = 3
    SUBMIT_BACKOFF = 1.5

    def _create_task(self, endpoint: str, site_key: str, page_url: str,
                     extra_data: dict[str, Any] | None, proxy: Any | None,
                     proxy_type: str, user_agent: str | None) -> str:
        body = {
            "key": self.api_key,
            "sitekey": site_key,
            "url": page_url,
            "enterprise": False,
        }
        problem = validate_sitekey(site_key, variant_family(
            variant_for_type(_FAMILY_BY_ENDPOINT.get(endpoint, "recaptcha"))))
        if problem:
            raise ValueError(problem)
        if extra_data:
            payload = dict(extra_data)
            if "enterprise" in payload:
                body["enterprise"] = bool(payload.pop("enterprise"))
            if payload:
                body["data"] = payload
        if proxy:
            if isinstance(proxy, dict):
                body["proxy"] = proxy
            else:
                body["proxy"] = self._proxy_payload(proxy, proxy_type)
        if user_agent:
            body["useragent"] = user_agent

        started = time.perf_counter()
        cooldown = self.gate.remaining()
        if cooldown > 0:
            METRICS.bump("rate_limited")
            raise RateLimited(
                f"Nopecha rate limit hit: account is cooling down for "
                f"{cooldown:.0f}s more",
                retry_after=cooldown,
            )

        resp = None
        transport_error: BaseException | None = None
        for attempt in range(1, self.SUBMIT_ATTEMPTS + 1):
            try:
                resp = self.session.post(
                    f"{self.BASE_URL}{endpoint}",
                    json=body,
                    headers=self._headers(),
                    timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
                )
            except (requests.ConnectionError, requests.Timeout) as exc:
                transport_error = exc
                METRICS.bump("submit_retries")
                if attempt >= self.SUBMIT_ATTEMPTS:
                    break
                time.sleep(self.SUBMIT_BACKOFF * attempt)
                continue

            if resp.status_code < 500 or attempt >= self.SUBMIT_ATTEMPTS:
                break
            METRICS.bump("submit_retries")
            time.sleep(self.SUBMIT_BACKOFF * attempt)

        if resp is None:
            raise RuntimeError(
                f"Nopecha submit failed: {type(transport_error).__name__}: "
                f"{transport_error}"
            )

        METRICS.record("submit", (time.perf_counter() - started) * 1000)
        METRICS.bump("jobs")
        record_tls_version(resp)
        data = self._parse(resp)

        job_id = data.get("data")
        if not job_id:
            message = data.get("message") or ""
            if resp.status_code == 429:
                METRICS.bump("rate_limited")
                wait = self.gate.strike(retry_after_seconds(resp))
                raise RateLimited(
                    f"Nopecha rate limit hit: {message}",
                    retry_after=wait,
                )
            detail = str(data.get("type") or "")
            if "sitekey" in detail.lower():
                raise SitekeyRejected(diagnose_sitekey_rejection(
                    site_key,
                    variant_family(variant_for_type(
                        _FAMILY_BY_ENDPOINT.get(endpoint, "recaptcha"))),
                    provider_message=detail,
                ))
            raise RuntimeError(
                f"Nopecha submit failed (HTTP {resp.status_code}): {data}"
            )
        self.gate.clear()
        return job_id

    def _get_result(self, endpoint: str, job_id: str,
                    budget: float | None = None,
                    site_key: str = "",
                    family: str = "recaptcha") -> str:
        budget_s = float(budget if budget is not None else self.timeout)
        deadline = time.time() + budget_s
        started = time.time()
        stall_limit = self.stall_timeout if self.stall_timeout and \
            self.stall_timeout > 0 else 0.0
        interval = self.poll_min
        polls = 0

        while time.time() < deadline:
            if self.cancel is not None and self.cancel.is_set():
                raise RuntimeError("job cancelled by a faster sibling job")
            started_poll = time.perf_counter()
            resp = self.session.get(
                f"{self.BASE_URL}{endpoint}",
                params={"id": job_id},
                headers=self._headers(),
                timeout=(CONNECT_TIMEOUT, READ_TIMEOUT),
            )
            METRICS.record("poll", (time.perf_counter() - started_poll) * 1000)
            METRICS.bump("polls")
            data = self._parse(resp)
            polls += 1
            self.emit("poll", {
                "job": job_id,
                "poll": polls,
                "elapsed_s": round(time.time() - started, 1),
                "remaining_s": round(max(0.0, deadline - time.time()), 1),
            })

            token = data.get("data")
            if token:
                return token

            error = data.get("error")
            message = data.get("message") or ""

            if stall_limit and time.time() - started > stall_limit:
                METRICS.bump("stalls")
                raise StalledJob(
                    f"Nopecha job {job_id} produced no token in "
                    f"{stall_limit:.0f}s - resubmit"
                )

            if resp.status_code == 429:
                METRICS.bump("rate_limited")
                pause = max(interval, retry_after_seconds(resp))
                time.sleep(min(pause, 30.0,
                               max(0.12, deadline - time.time())))
                interval = min(interval * 1.18, self.poll_max)
                continue

            if resp.status_code == 409 or error in (14, "14") or \
                    "incomplete" in message.lower():
                time.sleep(interval)
                interval = min(interval * 1.18, self.poll_max)
                continue

            if error in (10, "10") or resp.status_code == 404:
                METRICS.bump("stalls")
                detail = f"{data.get('type') or ''} {message}".strip()
                if "sitekey" in detail.lower():
                    raise SitekeyRejected(
                        diagnose_sitekey_rejection(
                            site_key, family, provider_message=detail))
                raise StalledJob(
                    f"Nopecha job {job_id} no longer exists upstream "
                    f"(error {error}) - resubmit"
                )

            if resp.status_code >= 500:
                time.sleep(interval)
                continue

            raise RuntimeError(
                f"Nopecha poll error {error} (HTTP {resp.status_code}): {message}"
            )

        raise TimeoutError(f"Nopecha timed out after {budget_s:.0f}s")

    def _submit_and_wait(self, endpoint: str, site_key: str, page_url: str,
                         extra: dict[str, Any] | None, proxy: Any | None,
                         proxy_type: str, user_agent: str | None,
                         budget: float | None = None) -> str:
        submit_started = time.perf_counter()
        try:
            job_id = self._create_task(endpoint, site_key, page_url,
                                       extra or None, proxy, proxy_type,
                                       user_agent)
        except RateLimited:
            raise
        except RuntimeError as exc:
            if not extra or "sitekey" in str(exc).lower():
                raise
            job_id = self._create_task(endpoint, site_key, page_url, None,
                                       proxy, proxy_type, user_agent)
        wait_started = time.perf_counter()
        self.last_submit_ms = round((wait_started - submit_started) * 1000, 2)
        try:
            code = self._get_result(
                endpoint, job_id, budget,
                site_key=site_key,
                family=_FAMILY_BY_ENDPOINT.get(endpoint, "recaptcha"))
        finally:
            self.last_wait_ms = round((time.perf_counter() - wait_started)
                                      * 1000, 2)
        return code

    def solve_v2(self, site_key: str, page_url: str,
                 proxy: Any | None = None, proxy_type: str = "http",
                 user_agent: str | None = None,
                 budget: float | None = None) -> CaptchaResult:
        code = self._submit_and_wait(
            variant_endpoint("recaptcha"), site_key, page_url, None, proxy,
            proxy_type, user_agent, budget)
        return CaptchaResult(code=code, valid_until=time.time() + TOKEN_TTL)

    def solve_v3(self, site_key: str, page_url: str,
                 action: str = "verify", min_score: float | None = None,
                 proxy: Any | None = None, proxy_type: str = "http",
                 user_agent: str | None = None,
                 budget: float | None = None) -> CaptchaResult:
        extra: dict[str, Any] = {"action": action}
        if min_score is not None:
            extra["score"] = min_score
        code = self._submit_and_wait(
            variant_endpoint("recaptcha3"), site_key, page_url, extra, proxy,
            proxy_type, user_agent, budget)
        return CaptchaResult(code=code, valid_until=time.time() + TOKEN_TTL)

    def solve_invisible(self, site_key: str, page_url: str,
                        action: str | None = None,
                        score: float | None = 0.9,
                        theme: str | None = None,
                        s_data: str | None = None,
                        proxy: Any | None = None, proxy_type: str = "http",
                        user_agent: str | None = None,
                        budget: float | None = None) -> CaptchaResult:
        extra: dict[str, Any] = {}
        if action:
            extra["action"] = action
            if theme:
                extra["theme"] = theme
            if score is not None:
                extra["score"] = score
            if s_data:
                extra["s"] = s_data
            endpoint = variant_endpoint("recaptcha3")
        else:
            if theme:
                extra["theme"] = theme
            if s_data:
                extra["s"] = s_data
            endpoint = variant_endpoint("recaptcha_invisible")
        code = self._submit_and_wait(endpoint, site_key, page_url,
                                     extra or None, proxy, proxy_type,
                                     user_agent, budget)
        return CaptchaResult(code=code, valid_until=time.time() + TOKEN_TTL)

    def solve_hcaptcha(self, site_key: str, page_url: str,
                       rqdata: str | None = None,
                       host: str | None = None,
                       is_enterprise: bool = False,
                       proxy: Any | None = None, proxy_type: str = "http",
                       user_agent: str | None = None,
                       budget: float | None = None) -> CaptchaResult:
        extra: dict[str, Any] = {}
        if rqdata:
            extra["rqdata"] = rqdata
        if host:
            extra["host"] = host
        if is_enterprise:
            extra["enterprise"] = True
        code = self._submit_and_wait(
            variant_endpoint("hcaptcha"), site_key, page_url, extra or None,
            proxy, proxy_type, user_agent, budget)
        return CaptchaResult(code=code, valid_until=time.time() + TOKEN_TTL)

    def solve_turnstile(self, site_key: str, page_url: str,
                        action: str | None = None,
                        c_data: str | None = None,
                        chl_page_data: str | None = None,
                        proxy: Any | None = None, proxy_type: str = "http",
                        user_agent: str | None = None,
                        budget: float | None = None) -> CaptchaResult:
        extra: dict[str, Any] = {}
        if action:
            extra["action"] = action
        if c_data:
            extra["cData"] = c_data
        if chl_page_data:
            extra["chlPageData"] = chl_page_data

        total = float(budget if budget is not None else self.timeout)
        window = float(min(self.TURNSTILE_JOB_WINDOW, total))
        deadline = time.time() + total
        attempt = 0
        last_error: BaseException | None = None
        min_slice = min(self.TURNSTILE_MIN_WINDOW, window)

        while time.time() < deadline:
            remaining = deadline - time.time()
            if remaining < min_slice:
                break
            attempt += 1
            try:
                code = self._submit_and_wait(
                    variant_endpoint("turnstile"), site_key, page_url,
                    extra or None, proxy, proxy_type, user_agent,
                    min(window, remaining))
            except (StalledJob, TimeoutError) as exc:
                last_error = exc
                METRICS.bump("turnstile_resubmits")
                if time.time() >= deadline:
                    break
                backoff = min(6.0, 1.0 * (2 ** min(attempt - 1, 3)))
                time.sleep(min(backoff + random.uniform(0.0, 0.5),
                               max(0.0, deadline - time.time())))
                continue
            return CaptchaResult(code=code, valid_until=time.time() + TOKEN_TTL)

        if last_error is not None:
            raise last_error
        raise TimeoutError(
            f"Nopecha turnstile budget of {total:.0f}s exhausted after "
            f"{attempt} jobs"
        )

    def solve(self, variant: str, site_key: str, page_url: str,
              action: str | None = None, score: float | None = None,
              theme: str | None = None, s_data: str | None = None,
              rqdata: str | None = None, host: str | None = None,
              is_enterprise: bool = False,
              c_data: str | None = None, chl_page_data: str | None = None,
              proxy: Any | None = None, proxy_type: str = "http",
              user_agent: str | None = None,
              budget: float | None = None) -> CaptchaResult:
        enterprise = is_enterprise or variant_enterprise(variant)
        if variant == "recaptcha_enterprise3":
            extra: dict[str, Any] = {"action": action or "verify"}
            if score is not None:
                extra["score"] = score
            if enterprise:
                extra["enterprise"] = True
            code = self._submit_and_wait(
                variant_endpoint(variant), site_key, page_url, extra, proxy,
                proxy_type, user_agent, budget)
            return CaptchaResult(code=code, valid_until=time.time() + TOKEN_TTL)
        if variant == "recaptcha_enterprise":
            extra = {"enterprise": True}
            if action:
                extra["action"] = action
            if theme:
                extra["theme"] = theme
            if s_data:
                extra["s"] = s_data
            code = self._submit_and_wait(
                variant_endpoint(variant), site_key, page_url, extra, proxy,
                proxy_type, user_agent, budget)
            return CaptchaResult(code=code, valid_until=time.time() + TOKEN_TTL)
        if variant == "hcaptcha_enterprise":
            extra = {"enterprise": True}
            if rqdata:
                extra["rqdata"] = rqdata
            if host:
                extra["host"] = host
            code = self._submit_and_wait(
                variant_endpoint(variant), site_key, page_url, extra, proxy,
                proxy_type, user_agent, budget)
            return CaptchaResult(code=code, valid_until=time.time() + TOKEN_TTL)
        if variant == "recaptcha3":
            return self.solve_v3(
                site_key, page_url, action=action or "verify",
                min_score=score,
                proxy=proxy, proxy_type=proxy_type, user_agent=user_agent,
                budget=budget)
        if variant == "recaptcha_invisible":
            return self.solve_invisible(
                site_key, page_url, action=action, score=score, theme=theme,
                s_data=s_data, proxy=proxy, proxy_type=proxy_type,
                user_agent=user_agent, budget=budget)
        if variant == "hcaptcha":
            return self.solve_hcaptcha(
                site_key, page_url, rqdata=rqdata, host=host,
                is_enterprise=enterprise,
                proxy=proxy, proxy_type=proxy_type, user_agent=user_agent,
                budget=budget)
        if variant == "turnstile":
            return self.solve_turnstile(
                site_key, page_url, action=action, c_data=c_data,
                chl_page_data=chl_page_data, proxy=proxy,
                proxy_type=proxy_type, user_agent=user_agent, budget=budget)
        return self.solve_v2(
            site_key, page_url, proxy=proxy, proxy_type=proxy_type,
            user_agent=user_agent, budget=budget)


_FAMILY_BY_ENDPOINT = {
    "/v1/token/recaptcha2": "recaptcha",
    "/v1/token/recaptcha3": "recaptcha",
    "/v1/token/hcaptcha": "hcaptcha",
    "/v1/token/turnstile": "turnstile",
}

_SOLVER_LOCK = threading.Lock()
_SOLVERS: dict[tuple[str, int, float], NopechaSolver] = {}


def get_solver(timeout: int = 180, stall_timeout: float = 0.0,
               api_key: str | None = None) -> NopechaSolver:
    """Return a pooled Nopecha client.

    The cache key carries the timeout and the stall watchdog, so a health
    probe that asks for a 10s client can never poison the 300s client the
    solve path wants.
    """
    key = (api_key or "").strip()
    if not key:
        key = load_api_key()
    cache_key = (key, int(timeout), float(stall_timeout))
    with _SOLVER_LOCK:
        solver = _SOLVERS.get(cache_key)
        if solver is None:
            solver = NopechaSolver(
                key,
                timeout=timeout,
                stall_timeout=stall_timeout,
                gate=rate_gate(
                    f"nopecha:{hashlib.sha256(key.encode()).hexdigest()[:12]}"),
            )
            _SOLVERS[cache_key] = solver
        return solver



PROVIDER_NAMES: tuple[str, ...] = ("nopecha", "2captcha", "dev-mero")


class TwoCaptchaSolver(BaseSolver):

    name = "2captcha"
    BASE_URL = "https://2captcha.com"

    def __init__(self, api_key: str, timeout: int = 120) -> None:
        super().__init__(api_key, timeout=timeout)
        self.poll_interval = 5
        self.session = shared_session()

    def _submit(self, payload: dict[str, Any]) -> str:
        started = time.perf_counter()
        resp = self.session.post(
            f"{self.BASE_URL}/in.php", data=payload,
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
        self.last_submit_ms = round((time.perf_counter() - started) * 1000, 2)
        try:
            data = resp.json()
        except ValueError as exc:
            raise RuntimeError(
                f"2captcha returned non-JSON (HTTP {resp.status_code}): "
                f"{resp.text[:200]}") from exc
        if data.get("status") != 1:
            message = str(data.get("request") or "")
            if "sitekey" in message.lower() or "invalid" in message.lower():
                raise SitekeyRejected(f"2captcha refused the sitekey: {message}")
            raise RuntimeError(f"2captcha submit failed: {message}")
        return str(data["request"])

    def _poll(self, captcha_id: str, budget: float | None) -> str:
        budget_s = float(budget if budget is not None else self.timeout)
        deadline = time.time() + budget_s
        started = time.perf_counter()
        polls = 0
        while True:
            polls += 1
            resp = self.session.get(
                f"{self.BASE_URL}/res.php",
                params={"key": self.api_key, "action": "get",
                        "id": captcha_id, "json": 1},
                timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
            try:
                data = resp.json()
            except ValueError as exc:
                raise RuntimeError(
                    f"2captcha returned non-JSON on poll: "
                    f"{resp.text[:200]}") from exc
            if data.get("status") == 1:
                self.last_wait_ms = round(
                    (time.perf_counter() - started) * 1000, 2)
                return str(data["request"])
            message = str(data.get("request") or "")
            if message == "CAPCHA_NOT_READY":
                self.emit("poll", {
                    "job": captcha_id,
                    "poll": polls,
                    "elapsed_s": round(time.perf_counter() - started, 1),
                    "remaining_s": round(max(0.0, deadline - time.time()), 1),
                })
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                time.sleep(min(self.poll_interval, remaining))
                continue
            if "sitekey" in message.lower():
                raise SitekeyRejected(f"2captcha refused the sitekey: {message}")
            raise RuntimeError(f"2captcha poll error: {message}")
        raise TimeoutError(f"2captcha timed out after {budget_s:.0f}s")

    def solve(self, variant: str, site_key: str, page_url: str,
              action: str | None = None, score: float | None = None,
              theme: str | None = None, s_data: str | None = None,
              rqdata: str | None = None, host: str | None = None,
              is_enterprise: bool = False, c_data: str | None = None,
              chl_page_data: str | None = None, proxy: Any | None = None,
              proxy_type: str = "http", user_agent: str | None = None,
              budget: float | None = None) -> CaptchaResult:
        payload: dict[str, Any] = {"key": self.api_key, "json": 1}
        family = variant_family(variant)
        if family == "turnstile":
            payload["method"] = "turnstile"
            payload["sitekey"] = site_key
            payload["pageurl"] = page_url
        elif family == "hcaptcha":
            payload["method"] = "hcaptcha"
            payload["sitekey"] = site_key
            payload["pageurl"] = page_url
            if rqdata:
                payload["rqdata"] = rqdata
        else:
            payload["method"] = "userrecaptcha"
            payload["googlekey"] = site_key
            payload["pageurl"] = page_url
            if variant in ("recaptcha3", "recaptcha_enterprise3"):
                payload["version"] = "v3"
                payload["action"] = action or "verify"
                if score is not None:
                    payload["min_score"] = score
            if theme:
                payload["theme"] = theme
            if s_data:
                payload["s"] = s_data
        if proxy:
            if isinstance(proxy, dict):
                creds = ""
                if proxy.get("username"):
                    creds = f"{proxy.get('username')}:{proxy.get('password', '')}@"
                payload["proxy"] = f"{creds}{proxy.get('host', '')}:" \
                                   f"{proxy.get('port', '')}"
            else:
                payload["proxy"] = str(proxy)
            payload["proxytype"] = (proxy_type or "http").upper()
        if user_agent:
            payload["header_acao"] = 1
            payload["useragent"] = user_agent
        captcha_id = self._submit(payload)
        code = self._poll(captcha_id, budget)
        return CaptchaResult(code=code, valid_until=time.time() + TOKEN_TTL)

    def balance(self) -> float:
        resp = self.session.get(
            f"{self.BASE_URL}/res.php",
            params={"key": self.api_key, "action": "getbalance", "json": 1},
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
        data = resp.json()
        if data.get("status") != 1:
            raise RuntimeError(f"2captcha balance failed: {data.get('request')}")
        return float(data["request"])

    def status(self) -> dict[str, Any]:
        return {"provider": self.name, "credit": self.balance()}


class DevMeroSolver(BaseSolver):

    name = "dev-mero"
    BASE_URL = "https://solver.dev-mero.com"

    SERVICE_BY_VARIANT: ClassVar[dict[str, str]] = {
        "recaptcha": "recaptchav2",
        "recaptcha_invisible": "recaptchav2",
        "recaptcha_enterprise": "recaptchav2",
        "recaptcha3": "recaptchav3",
        "recaptcha_enterprise3": "recaptchav3",
        "hcaptcha": "hcaptcha",
        "hcaptcha_enterprise": "hcaptcha",
        "turnstile": "turnstile",
    }

    def __init__(self, api_key: str, timeout: int = 180) -> None:
        super().__init__(api_key, timeout=timeout)
        self.poll_interval = 3
        self.session = shared_session()

    def _headers(self) -> dict[str, str]:
        return {"x-api-key": self.api_key, "Content-Type": "application/json",
                "Accept": "application/json"}

    def _submit(self, service: str, params: dict[str, Any]) -> str:
        started = time.perf_counter()
        resp = self.session.post(
            f"{self.BASE_URL}/{service}", json=params,
            headers=self._headers(),
            timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
        self.last_submit_ms = round((time.perf_counter() - started) * 1000, 2)
        if resp.status_code >= 500:
            raise RuntimeError(
                f"dev-mero submit failed (HTTP {resp.status_code})")
        try:
            data = resp.json()
        except ValueError as exc:
            raise RuntimeError(
                f"dev-mero returned non-JSON: {resp.text[:200]}") from exc
        task_id = data.get("task_id") or data.get("data")
        if not task_id:
            detail = str(data.get("detail") or data.get("message") or data)
            if "sitekey" in detail.lower() or "invalid" in detail.lower():
                raise SitekeyRejected(f"dev-mero refused the sitekey: {detail}")
            raise RuntimeError(f"dev-mero submit failed: {detail}")
        return str(task_id)

    def _poll(self, task_id: str, budget: float | None) -> str:
        budget_s = float(budget if budget is not None else self.timeout)
        deadline = time.time() + budget_s
        started = time.perf_counter()
        polls = 0
        while True:
            polls += 1
            resp = self.session.get(
                f"{self.BASE_URL}/result/{task_id}", headers=self._headers(),
                timeout=(CONNECT_TIMEOUT, READ_TIMEOUT))
            try:
                data = resp.json()
            except ValueError:
                data = {}
            token = data.get("token") or data.get("data")
            if token:
                self.last_wait_ms = round(
                    (time.perf_counter() - started) * 1000, 2)
                return str(token)
            status = str(data.get("status") or "")
            if status in ("failed", "error"):
                detail = str(data.get("error") or data.get("detail") or data)
                if "sitekey" in detail.lower():
                    raise SitekeyRejected(
                        f"dev-mero refused the sitekey: {detail}")
                raise RuntimeError(f"dev-mero job failed: {detail}")
            self.emit("poll", {
                "job": task_id,
                "poll": polls,
                "elapsed_s": round(time.perf_counter() - started, 1),
                "remaining_s": round(max(0.0, deadline - time.time()), 1),
            })
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            time.sleep(min(self.poll_interval, remaining))
        raise TimeoutError(f"dev-mero timed out after {budget_s:.0f}s")

    def solve(self, variant: str, site_key: str, page_url: str,
              action: str | None = None, score: float | None = None,
              theme: str | None = None, s_data: str | None = None,
              rqdata: str | None = None, host: str | None = None,
              is_enterprise: bool = False, c_data: str | None = None,
              chl_page_data: str | None = None, proxy: Any | None = None,
              proxy_type: str = "http", user_agent: str | None = None,
              budget: float | None = None) -> CaptchaResult:
        service = self.SERVICE_BY_VARIANT.get(variant, "recaptchav2")
        params: dict[str, Any] = {"sitekey": site_key, "url": page_url}
        if variant in ("recaptcha3", "recaptcha_enterprise3"):
            params["action"] = action or "verify"
        if rqdata:
            params["rqdata"] = rqdata
        if theme:
            params["theme"] = theme
        if proxy and isinstance(proxy, dict):
            creds = ""
            if proxy.get("username"):
                creds = f"{proxy.get('username')}:{proxy.get('password', '')}@"
            params["proxy"] = f"{creds}{proxy.get('host', '')}:" \
                              f"{proxy.get('port', '')}"
        task_id = self._submit(service, params)
        code = self._poll(task_id, budget)
        return CaptchaResult(code=code, valid_until=time.time() + TOKEN_TTL)

    def balance(self) -> float:
        raise RuntimeError("dev-mero exposes no balance endpoint")

    def status(self) -> dict[str, Any]:
        return {"provider": self.name, "credit": None}


def provider_chain(provider: str = "auto", fallback: bool = True) -> list[str]:
    name = (provider or "auto").strip().lower()
    if name and name != "auto":
        if name not in PROVIDER_NAMES:
            raise ValueError(
                f"unknown provider {provider!r} - use one of: "
                + ", ".join(PROVIDER_NAMES))
        return [name]
    return list(PROVIDER_NAMES) if fallback else ["nopecha"]


_PROVIDER_SOLVERS: dict[tuple[str, str, int], BaseSolver] = {}
_PROVIDER_SOLVERS_LOCK = threading.Lock()


def get_provider_solver(provider: str, timeout: int = 180,
                        stall_timeout: float = 0.0,
                        api_key: str | None = None) -> BaseSolver:
    """Return a pooled client for one provider.

    Clients are cached per (provider, key, timeout) so the HTTP session, the
    TLS context and the cooldown gate are built once instead of per request.
    """
    if provider == "nopecha":
        return get_solver(timeout=timeout, stall_timeout=stall_timeout,
                          api_key=api_key)
    if provider == "2captcha":
        key = (api_key or "").strip() or load_two_captcha_key()
    elif provider == "dev-mero":
        key = (api_key or "").strip() or load_dev_mero_key()
    else:
        raise ValueError(f"unknown provider {provider!r}")

    cache_key = (provider, key, int(timeout))
    with _PROVIDER_SOLVERS_LOCK:
        solver = _PROVIDER_SOLVERS.get(cache_key)
        if solver is None:
            if provider == "2captcha":
                solver = TwoCaptchaSolver(key, timeout=timeout)
            else:
                solver = DevMeroSolver(key, timeout=timeout)
            _PROVIDER_SOLVERS[cache_key] = solver
        return solver




class RenderEngine:
    """One Chromium, one event loop, reused by every render.

    Launching a browser per request costs a second or more of pure overhead
    and the Playwright sync API cannot be shared between threads. The engine
    owns a private asyncio loop on a daemon thread, keeps a single browser
    alive, and hands rendered HTML back to whichever thread asked for it.
    """

    def __init__(self) -> None:
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._browser: Any = None
        self._playwright: Any = None
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._failure: str | None = None

    async def _boot(self) -> None:
        try:
            from playwright.async_api import async_playwright
            self._playwright = await async_playwright().start()
            self._browser = await self._playwright.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-dev-shm-usage",
                      "--disable-gpu", "--no-first-run", "--no-default-browser-check"],
            )
        except Exception as exc:
            self._failure = f"{type(exc).__name__}: {exc}"
            LOGGER.warning("render engine unavailable: %s", self._failure)
        finally:
            self._ready.set()

    def _run(self) -> None:
        loop = self._loop
        if loop is None:
            self._ready.set()
            return
        asyncio.set_event_loop(loop)
        try:
            loop.create_task(self._boot())
            loop.run_forever()
        except Exception:
            LOGGER.debug("render loop died", exc_info=True)
        finally:
            self._ready.set()
            with contextlib.suppress(Exception):
                loop.run_until_complete(loop.shutdown_asyncgens())
            loop.close()

    def _ensure(self) -> bool:
        with self._lock:
            if self._thread is None:
                self._loop = asyncio.new_event_loop()
                self._thread = threading.Thread(
                    target=self._run, name="captcha-render", daemon=True)
                self._thread.start()
        self._ready.wait(timeout=45.0)
        return self._browser is not None

    async def _render(self, url: str, user_agent: str | None,
                      timeout: int, wait_ms: int) -> str:
        browser = self._browser
        if browser is None:
            raise RuntimeError(self._failure or "render engine unavailable")
        context = await browser.new_context(
            user_agent=user_agent or DEFAULT_UA,
            ignore_https_errors=True,
        )
        try:
            page = await context.new_page()
            await page.goto(url, timeout=int(timeout * 1000),
                            wait_until="domcontentloaded")
            if wait_ms > 0:
                await page.wait_for_timeout(wait_ms)
            return await page.content()
        finally:
            with contextlib.suppress(Exception):
                await context.close()

    def render(self, url: str, user_agent: str | None = None,
               timeout: int = 30, wait_ms: int = 2500) -> str:
        if not self._ensure():
            raise RuntimeError(self._failure or "render engine unavailable")
        loop = self._loop
        if loop is None:
            raise RuntimeError("render engine loop is gone")
        future = asyncio.run_coroutine_threadsafe(
            self._render(url, user_agent, timeout, wait_ms), loop)
        return str(future.result(timeout=timeout + 25))

    def available(self) -> bool:
        return self._ensure()

    def close(self) -> None:
        with self._lock:
            browser, self._browser = self._browser, None
            playwright, self._playwright = self._playwright, None
            loop, self._loop = self._loop, None
            thread, self._thread = self._thread, None
        if loop is None:
            return
        if browser is not None:
            with contextlib.suppress(Exception):
                asyncio.run_coroutine_threadsafe(browser.close(), loop).result(10)
        if playwright is not None:
            with contextlib.suppress(Exception):
                asyncio.run_coroutine_threadsafe(playwright.stop(), loop).result(10)
        with contextlib.suppress(Exception):
            loop.call_soon_threadsafe(loop.stop)
        if thread is not None:
            thread.join(timeout=5)


_RENDER_ENGINE = RenderEngine()


def render_page(url: str, user_agent: str | None = None,
                timeout: int = 30, wait_ms: int = 2500) -> str:
    return _RENDER_ENGINE.render(url, user_agent=user_agent,
                                 timeout=timeout, wait_ms=wait_ms)


def render_available() -> bool:
    return _RENDER_ENGINE.available()


def _script_urls(html: str, base_url: str) -> list[str]:
    urls: list[str] = []
    for match in _SCRIPT_SRC.finditer(html or ""):
        abs_src = urljoin(base_url, match.group(1))
        if abs_src not in urls:
            urls.append(abs_src)
    return urls


def _fetch_script_body(url: str, getter: requests.Session,
                       headers: dict[str, str], timeout: int) -> str:
    try:
        resp = getter.get(url, headers=headers, timeout=timeout)
    except Exception:
        return ""
    if resp.status_code >= 400:
        return ""
    return resp.text


def _fetch_script_bundles(urls: list[str], getter: requests.Session,
                          headers: dict[str, str], timeout: int,
                          workers: int = 8) -> list[tuple[str, str]]:
    """Pull the external bundles in parallel.

    Fetching them one by one paid the full round trip of every bundle
    before the first key could even be looked at. In parallel the wall
    clock is the slowest bundle, not the sum of them.
    """
    if not urls:
        return []
    if len(urls) == 1:
        bodies = [_fetch_script_body(urls[0], getter, headers, timeout)]
    else:
        with ThreadPoolExecutor(max_workers=min(workers, len(urls)),
                                thread_name_prefix="script") as pool:
            bodies = list(pool.map(
                lambda item: _fetch_script_body(item, getter, headers, timeout),
                urls))
    return [(url, body)
            for url, body in zip(urls, bodies, strict=True) if body]


def probe_captcha_page(url: str, user_agent: str | None = None,
                       timeout: int = PROBE_TIMEOUT, max_scripts: int = 12,
                       session: requests.Session | None = None,
                       scan_scripts: bool = True,
                       render: bool = True) -> dict[str, Any]:

    cache_key = (f"{url}|{user_agent or DEFAULT_UA}|{int(scan_scripts)}"
                 f"|{int(render)}")
    cached = PROBE_CACHE.get(cache_key)
    if cached is not None:
        METRICS.bump("probe_cache_hit")
        return cached

    report = _probe_captcha_page(url, user_agent=user_agent, timeout=timeout,
                                 max_scripts=max_scripts, session=session,
                                 scan_scripts=scan_scripts, render=render)
    PROBE_CACHE.put(cache_key, report)
    METRICS.bump("probe")
    METRICS.record("probe", report.get("latency_ms") or 0.0)
    return report


def _probe_captcha_page(url: str, user_agent: str | None = None,
                        timeout: int = PROBE_TIMEOUT, max_scripts: int = 12,
                        session: requests.Session | None = None,
                        scan_scripts: bool = True,
                        render: bool = True) -> dict[str, Any]:
    started = time.perf_counter()
    getter = session or shared_session()
    headers = {"user-agent": user_agent or DEFAULT_UA}

    try:
        resp = getter.get(url, headers=headers, timeout=timeout)
        html = resp.text
        status = resp.status_code
    except Exception as exc:
        raise RuntimeError(
            f"page fetch failed: {type(exc).__name__}: {exc}") from exc

    report = _analyze_html(html, url, status, getter, headers, timeout,
                           max_scripts, scan_scripts)

    if render and not report.get("sitekey") and not report.get("candidates"):
        try:
            rendered = render_page(url, user_agent=user_agent,
                                   timeout=max(timeout, 20))
        except Exception:
            rendered = ""
        if rendered and rendered != html:
            rendered_report = _analyze_html(rendered, url, status, getter,
                                            headers, timeout, max_scripts,
                                            scan_scripts)
            if rendered_report.get("sitekey") or \
                    rendered_report.get("candidates"):
                rendered_report["source"] = "render"
                rendered_report["rendered"] = True
                rendered_report["latency_ms"] = round(
                    (time.perf_counter() - started) * 1000, 2)
                return rendered_report
            report = rendered_report

    report["latency_ms"] = round((time.perf_counter() - started) * 1000, 2)
    return report


def _analyze_html(html: str, url: str, status: int,
                  getter: requests.Session, headers: dict[str, str],
                  timeout: int, max_scripts: int,
                  scan_scripts: bool) -> dict[str, Any]:
    recaptcha_urls = extract_recaptcha_urls(html, base_url=url)
    hcaptcha_urls = extract_hcaptcha_urls(html, base_url=url)
    turnstile_urls = [u.rstrip("),;") for u in _TURNSTILE_URL.findall(html)]
    turnstile_urls = [urljoin(url, u) for u in turnstile_urls]

    recaptcha_keys = extract_sitekeys(html)
    hcaptcha_keys = extract_hcaptcha_sitekeys(html)
    turnstile_keys = extract_turnstile_sitekeys(html)

    candidates = collect_sitekey_candidates(html)
    has_turnstile_widget = bool(_TURNSTILE_URL.search(html))
    has_hcaptcha_widget = bool(_HCAPTCHA_URL.search(html))

    sitekey: str | None = None
    family: str | None = None
    source: str | None = None
    source_url: str | None = None

    if has_hcaptcha_widget and hcaptcha_keys:
        sitekey, family, source = hcaptcha_keys[0], "hcaptcha", "html"
    elif has_turnstile_widget and turnstile_keys:
        sitekey, family, source = turnstile_keys[0], "turnstile", "html"
    elif hcaptcha_keys and not recaptcha_keys:
        sitekey, family, source = hcaptcha_keys[0], "hcaptcha", "html"
    elif turnstile_keys and not recaptcha_keys:
        sitekey, family, source = turnstile_keys[0], "turnstile", "html"
    elif recaptcha_keys:
        sitekey, family, source = recaptcha_keys[0], "recaptcha", "html"

    scripts = _script_urls(html, url)
    script_count = 0
    if sitekey is None and candidates:
        picked = pick_sitekey(candidates)
        if picked:
            sitekey = picked["key"]
            family = picked["variant"]
            source = picked.get("source") or "candidate"

    if sitekey is None and scan_scripts:
        for abs_src, js in _fetch_script_bundles(scripts[:max_scripts], getter,
                                                headers, timeout):
            script_count += 1
            found = collect_sitekey_candidates(js)
            picked = pick_sitekey(found)
            if picked:
                sitekey = picked["key"]
                family = picked["variant"]
                if family in ("recaptcha", "recaptcha_invisible",
                              "recaptcha3"):
                    family = "recaptcha"
                source, source_url = "script", abs_src
                candidates.extend(found)
                break

    if sitekey and _looks_like_uuid(sitekey) and family != "turnstile":
        family = "hcaptcha"

    profile = detect_recaptcha_profile(html)

    widget = "unknown"
    if family in ("recaptcha", "recaptcha3", "recaptcha_invisible"):
        if profile["is_v3"]:
            widget = "badge"
            family = "recaptcha3"
        elif profile["is_invisible"]:
            widget = "invisible"
            family = "recaptcha_invisible"
        else:
            widget = "checkbox"
            family = "recaptcha"
    elif family == "hcaptcha":
        widget = "checkbox"
    elif family == "turnstile":
        widget = turnstile_widget_label(html)

    if sitekey:
        for item in candidates:
            if item["key"] == sitekey and item.get("variant") == "recaptcha" \
                    and family in ("recaptcha3", "recaptcha_invisible"):
                item["variant"] = family
                break

    enterprise = detect_enterprise(html)

    if not family and sitekey:
        family = classify_sitekey(sitekey)

    if enterprise:
        if family == "recaptcha3":
            family = "recaptcha_enterprise3"
            widget = "badge"
        elif family == "recaptcha_invisible":
            family = "recaptcha_enterprise"
            widget = "invisible"
        elif family == "recaptcha":
            family = "recaptcha_enterprise"
        elif family == "hcaptcha":
            family = "hcaptcha_enterprise"

    hcaptcha_options = extract_hcaptcha_options(html)
    turnstile_options = extract_turnstile_options(html)
    turnstile_widget = extract_turnstile_widget(html)

    response_field = profile.get("response_field")
    action_field = profile.get("action_field")
    if family in ("hcaptcha", "hcaptcha_enterprise"):
        if response_field in (None, "", "g-recaptcha-response"):
            response_field = variant_token_field("hcaptcha")
        action_field = None
    elif family == "turnstile":
        if response_field in (None, "", "g-recaptcha-response"):
            response_field = variant_token_field("turnstile")
        action_field = None

    return {
        "url": url,
        "http_status": status,
        "sitekey": sitekey,
        "sitekeys": [c["key"] for c in candidates]
                    or (recaptcha_keys + hcaptcha_keys
                        + (turnstile_keys[:1] if turnstile_keys else [])),
        "candidates": candidates,
        "type": family or "unknown",
        "widget": widget,
        "enterprise": enterprise,
        "source": source,
        "source_url": source_url,
        "recaptcha_urls": recaptcha_urls,
        "hcaptcha_urls": hcaptcha_urls,
        "turnstile_urls": turnstile_urls,
        "script_count": script_count,
        "action": profile.get("action"),
        "action_field": action_field,
        "response_field": response_field,
        "is_v3": profile.get("is_v3"),
        "is_invisible": profile.get("is_invisible"),
        "rqdata": hcaptcha_options.get("rqdata"),
        "hcaptcha_host": hcaptcha_options.get("host"),
        "turnstile_action": turnstile_options.get("action"),
        "turnstile_cdata": turnstile_options.get("cData"),
        "turnstile_chl_page_data": turnstile_options.get("chlPageData"),
        "turnstile_appearance": turnstile_widget.get("appearance"),
        "turnstile_mode": turnstile_widget.get("mode"),
        "html": html,
        "latency_ms": 0.0,
    }



def resolve_variant(requested: str, report: dict[str, Any],
                    sitekey: str, candidate: dict[str, Any] | None = None
                    ) -> str:
    wanted = variant_for_type(requested)
    if wanted != "auto":
        return wanted

    shape = classify_sitekey(sitekey)
    cand_variant = (candidate or {}).get("variant") or ""
    detected = report.get("type") or ""
    detected_family = detected.split("_", 1)[0] if detected else ""

    if shape == "hcaptcha":
        family = "hcaptcha"
    elif shape == "turnstile":
        family = "turnstile"
    elif detected_family in ("recaptcha", "hcaptcha", "turnstile"):
        family = detected_family
    elif cand_variant:
        family = variant_family(cand_variant) or "recaptcha"
    else:
        family = "recaptcha"

    enterprise = bool(report.get("enterprise")) or \
        variant_enterprise(cand_variant) or variant_enterprise(detected)

    if family == "hcaptcha":
        return "hcaptcha_enterprise" if enterprise else "hcaptcha"

    if family == "turnstile":
        return "turnstile"

    if report.get("is_v3") or cand_variant == "recaptcha3":
        return "recaptcha_enterprise3" if enterprise else "recaptcha3"

    if report.get("is_invisible") or cand_variant == "recaptcha_invisible":
        return "recaptcha_enterprise" if enterprise else "recaptcha_invisible"

    return "recaptcha_enterprise" if enterprise else "recaptcha"


def resolve_response_field(report: dict[str, Any] | None,
                           variant: str) -> str:
    family = variant_family(variant)
    declared = (report or {}).get("response_field")

    if family == "hcaptcha":
        if declared and declared != "g-recaptcha-response":
            return declared
        return variant_token_field("hcaptcha")

    if family == "turnstile":
        if declared and declared != "g-recaptcha-response":
            return declared
        return variant_token_field("turnstile")

    if declared:
        return declared
    return variant_token_field("recaptcha")


def _normalize_proxy(proxy: Any | None,
                     proxy_type: str | None) -> tuple[Any | None, str]:
    if not proxy:
        return None, proxy_type or "http"
    if isinstance(proxy, dict):
        return proxy, proxy.get("scheme") or proxy_type or "http"
    payload = parse_proxy(proxy, scheme=proxy_type)
    return payload, payload["scheme"]


def _solve_variant(solver: BaseSolver, variant: str, key: str, url: str,
                   agent: str, proxy_payload: Any | None, scheme: str,
                   action: str | None, score: float | None,
                   theme: str | None, s_data: str | None,
                   rqdata: str | None, report: dict[str, Any] | None,
                   timeout: int) -> CaptchaResult:
    c_data = None
    chl_page_data = None
    if variant == "turnstile" and report is not None:
        options = extract_turnstile_options(report.get("html") or "")
        if not action and options.get("action"):
            action = options.get("action")
        c_data = options.get("cData")
        chl_page_data = options.get("chlPageData")

    host = None
    if variant.startswith("hcaptcha") and report is not None:
        if not rqdata:
            rqdata = report.get("rqdata")
        host = report.get("hcaptcha_host")

    return solver.solve(
        variant=variant,
        site_key=key,
        page_url=url,
        action=action,
        score=score,
        theme=theme,
        s_data=s_data,
        rqdata=rqdata,
        host=host,
        is_enterprise=bool(report.get("enterprise")) if report else False,
        c_data=c_data,
        chl_page_data=chl_page_data,
        proxy=proxy_payload,
        proxy_type=scheme,
        user_agent=agent,
        budget=timeout,
    )


def _race_solves(solver: NopechaSolver, variant: str, key: str, jobs: int,
                 url: str, agent: str, proxy_payload: Any | None,
                 scheme: str, action: str | None, score: float | None,
                 theme: str | None, s_data: str | None,
                 rqdata: str | None, report: dict[str, Any] | None,
                 timeout: int) -> tuple[CaptchaResult | None, list[str],
                                       dict[str, float]]:

    cancel = threading.Event()
    winner: list[CaptchaResult] = []
    errors: list[str] = []
    timings: dict[str, float] = {}
    lock = threading.Lock()
    hook = current_progress()

    def worker() -> None:
        clone = NopechaSolver(
            solver.api_key, timeout=solver.timeout,
            stall_timeout=solver.stall_timeout, poll_min=solver.poll_min,
            poll_max=solver.poll_max, tls_version=solver.tls_version,
            cancel=cancel, gate=solver.gate)
        try:
            with progress_scope(hook):
                result = _solve_variant(clone, variant, key, url, agent,
                                        proxy_payload, scheme, action, score,
                                        theme, s_data, rqdata, report, timeout)
        except Exception as exc:
            with lock:
                errors.append(f"{type(exc).__name__}: {exc}")
            return
        with lock:
            if not winner:
                winner.append(result)
                timings["submit_ms"] = clone.last_submit_ms
                timings["wait_ms"] = clone.last_wait_ms
                cancel.set()

    threads = [threading.Thread(target=worker, daemon=True)
               for _ in range(max(1, jobs))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=timeout + 30)

    return (winner[0] if winner else None), errors, timings



def solve_captcha(url: str, sitekey: str | None = None,
                  captcha_type: str = "auto",
                  session: requests.Session | None = None,
                  user_agent: str | None = None,
                  timeout: int = 300,
                  stall_timeout: float = 0.0,
                  proxy: Any | None = None,
                  proxy_type: str | None = None,
                  api_key: str | None = None,
                  action: str | None = None,
                  score: float | None = None,
                  theme: str | None = None,
                  s_data: str | None = None,
                  rqdata: str | None = None,
                  secret: str | None = None,
                  submit: bool = False,
                  submit_url: str | None = None,
                  extra_fields: dict[str, Any] | None = None,
                  max_attempts: int = 4,
                  parallel_jobs: int = 1,
                  render: bool = True,
                  provider: str = "auto",
                  fallback: bool = True,
                  variant_fallback: bool | None = None,
                  provider_fallback: bool | None = None,
                  solver: BaseSolver | None = None) -> dict[str, Any]:
    started = time.perf_counter()
    url = normalize_target(url)
    agent = user_agent or DEFAULT_UA
    session = session or shared_session()
    timings: dict[str, Any] = {}

    def emit(stage: str, payload: dict[str, Any] | None = None) -> None:
        hook = current_progress()
        if hook is None:
            return
        try:
            hook(stage, payload or {})
        except Exception:
            LOGGER.debug("progress hook raised", exc_info=True)

    report: dict[str, Any] | None = None
    cache_key = f"{url}|{agent}"
    if sitekey is None:
        cached = SITEKEY_CACHE.get(cache_key)
        if cached is not None:
            cached_key = str(cached["key"])
            report = cached["report"]
            sitekey = cached_key
            plan = [{
                "key": cached_key,
                "variant": cached.get("variant") or "recaptcha",
                "name": "cached",
                "source": "sitekey-cache",
                "shape": classify_sitekey(cached_key),
            }]
            timings["sitekey_cache"] = "hit"
            METRICS.bump("sitekey_cache_hit")
        else:
            emit("probe", {"url": url})
            report = probe_captcha_page(url, user_agent=agent,
                                        session=session,
                                        timeout=PROBE_TIMEOUT,
                                        render=render)
            candidates = report.get("candidates") or []
            if not candidates:
                raise RuntimeError(f"no captcha key found on {url}")
            plan = rank_candidates(candidates, captcha_type)
            key = report.get("sitekey") or plan[0].get("key")
            emit("probe", {"url": url, "type": report.get("type"),
                           "sitekey": report.get("sitekey"),
                           "candidates": len(candidates)})
            if key:
                SITEKEY_CACHE.put(cache_key, {
                    "key": key,
                    "variant": report.get("type") or "recaptcha",
                    "report": slim_report(report),
                })
                timings["sitekey_cache"] = "miss"
    else:
        plan = [{
            "key": sitekey,
            "variant": variant_for_type(captcha_type),
            "name": "explicit",
            "source": "explicit",
            "shape": classify_sitekey(sitekey),
        }]

    use_variant_fallback = fallback if variant_fallback is None         else bool(variant_fallback)
    use_provider_fallback = fallback if provider_fallback is None         else bool(provider_fallback)
    providers = provider_chain(provider, use_provider_fallback)
    proxy_payload, scheme = _normalize_proxy(proxy, proxy_type)

    attempts: list[dict[str, Any]] = []
    token: str | None = None
    chosen_variant = "recaptcha"
    chosen_sitekey = ""
    chosen_provider = providers[0] if providers else "nopecha"
    valid_until: float | None = None
    last_error: str | None = None
    fallback_used = False
    rate_limit_hit: RateLimited | None = None
    chosen_solver = solver

    parallel_jobs = max(1, int(parallel_jobs))
    if parallel_jobs > 1 and plan:
        item = plan[0]
        key = item["key"]
        variant = item.get("variant") or "recaptcha"
        if report is not None:
            variant = resolve_variant(captcha_type, report, key, item)
        if variant == "auto":
            variant = "recaptcha"
        problem = validate_sitekey(key, variant_family(variant))
        if not problem:
            race_solver = (solver if isinstance(solver, NopechaSolver)
                           else get_solver(timeout=timeout,
                                           stall_timeout=stall_timeout,
                                           api_key=api_key))
            raced, errors, race_timings = _race_solves(
                race_solver, variant, key, parallel_jobs, url, agent,
                proxy_payload, scheme, action, score, theme, s_data, rqdata,
                report, timeout)
            timings["race_jobs"] = parallel_jobs
            timings.update(race_timings)
            if raced is not None:
                token = raced.code
                chosen_provider = "nopecha"
                chosen_variant = variant
                chosen_sitekey = key
                valid_until = raced.valid_until
                attempts.append({"sitekey": key, "variant": variant,
                                 "ok": True, "race_jobs": parallel_jobs})
            else:
                last_error = "; ".join(errors) or "race produced no token"

    for provider_index, provider_name in enumerate(providers):
        if token is not None:
            break
        # An api_key override belongs to the provider it was handed for -
        # the named one, or the head of the chain when the run is "auto".
        provider_key = api_key if provider_index == 0 else None
        try:
            active_solver = (
                solver if (solver is not None and provider_name == "nopecha")
                else get_provider_solver(
                    provider_name, timeout=timeout,
                    stall_timeout=stall_timeout, api_key=provider_key))
        except Exception as exc:
            detail = f"{type(exc).__name__}: {exc}"
            attempts.append({"provider": provider_name, "ok": False,
                             "stage": "provider", "error": detail})
            last_error = detail
            continue

        for item in (plan[:max(1, max_attempts)] if token is None else []):
            if token is not None:
                break
            key = item["key"]
            variant = item.get("variant") or "recaptcha"

            if report is None:
                try:
                    report = probe_captcha_page(url, user_agent=agent,
                                                session=session,
                                                timeout=PROBE_TIMEOUT,
                                                render=render)
                except Exception as exc:
                    report = None
                    last_error = f"{type(exc).__name__}: {exc}"

            if report is not None:
                variant = resolve_variant(captcha_type, report, key, item)
                if not action and report.get("action"):
                    action = report["action"]
                if item.get("variant") not in (None, "auto") and \
                        variant_for_type(captcha_type) != "auto":
                    variant = item["variant"]

            problem = validate_sitekey(key, variant_family(variant))
            if problem:
                attempts.append({"provider": provider_name, "sitekey": key,
                                 "variant": variant, "ok": False,
                                 "error": problem})
                last_error = problem
                continue

            if variant == "turnstile" and report is not None:
                options = extract_turnstile_options(report.get("html") or "")
                if not action and options.get("action"):
                    action = options.get("action")

            for rung in variant_ladder(variant, use_variant_fallback):
                emit("attempt", {"provider": provider_name,
                                 "variant": rung, "sitekey": key})
                try:
                    solved = _solve_variant(
                        active_solver, rung, key, url, agent, proxy_payload,
                        scheme, action, score, theme, s_data, rqdata, report,
                        timeout)
                except SitekeyRejected as exc:
                    detail = f"SitekeyRejected: {exc}"
                    attempts.append({"provider": provider_name, "sitekey": key,
                                     "variant": rung, "ok": False,
                                     "error": detail, "fallback": "variant"})
                    last_error = detail
                    continue
                except RateLimited as exc:
                    rate_limit_hit = exc
                    detail = f"RateLimited: {exc}"
                    attempts.append({"provider": provider_name, "sitekey": key,
                                     "variant": rung, "ok": False,
                                     "error": detail, "fallback": "provider"})
                    last_error = detail
                    break
                except (StalledJob, TimeoutError) as exc:
                    detail = f"{type(exc).__name__}: {exc}"
                    attempts.append({"provider": provider_name, "sitekey": key,
                                     "variant": rung, "ok": False,
                                     "error": detail, "fallback": "provider"})
                    last_error = detail
                    break
                except Exception as exc:
                    detail = f"{type(exc).__name__}: {exc}"
                    attempts.append({"provider": provider_name, "sitekey": key,
                                     "variant": rung, "ok": False,
                                     "error": detail, "fallback": "provider"})
                    last_error = detail
                    break

                chosen_provider = provider_name
                chosen_solver = active_solver
                fallback_used = (fallback_used or rung != variant
                                 or provider_index > 0)
                attempts.append({"provider": provider_name, "sitekey": key,
                                 "variant": rung, "ok": True,
                                 "fallback": rung != variant})
                token = solved.code
                chosen_variant = rung
                chosen_sitekey = key
                valid_until = solved.valid_until
                break

    if token is None:
        if rate_limit_hit is not None:
            raise rate_limit_hit
        detail = "; ".join(a.get("error", "") for a in attempts)
        if not detail:
            detail = last_error or "no attempt was made"
        raise RuntimeError(f"every captcha key on {url} failed - {detail}")

    verdict_score: float | None = None
    score_source = "n/a"
    action_name: str | None = action
    verify_secret = resolve_secret(secret, chosen_variant)
    if verify_secret:
        emit("verify", {"variant": chosen_variant})
        verdict = siteverify(token, secret=verify_secret,
                             captcha_type=chosen_variant)
        raw_score = verdict.get("score")
        verdict_score = float(raw_score) if isinstance(raw_score, (int, float)) \
            else None
        action_name = verdict.get("action") or action
        score_source = "siteverify"
    elif chosen_variant.startswith("recaptcha3"):
        score_source = "needs-secret"

    response_field = resolve_response_field(report, chosen_variant)
    action_field = report.get("action_field") if report else None
    if variant_family(chosen_variant) != "recaptcha":
        action_field = None

    timings.setdefault("submit_ms",
                        getattr(chosen_solver, "last_submit_ms", 0.0))
    timings.setdefault("wait_ms",
                        getattr(chosen_solver, "last_wait_ms", 0.0))
    timings["total_ms"] = round((time.perf_counter() - started) * 1000, 2)

    result: dict[str, Any] = {
        "url": url,
        "ok": True,
        "type": chosen_variant,
        "label": variant_label(chosen_variant),
        "provider": chosen_provider,
        "fallback_used": fallback_used,
        "sitekey": chosen_sitekey,
        "token": token,
        "token_len": len(token),
        "token_sha": hashlib.sha256(token.encode("utf-8")).hexdigest()[:12],
        "score": verdict_score,
        "score_source": score_source,
        "action": action_name,
        "action_field": action_field,
        "response_field": response_field,
        "widget": report.get("widget") if report else None,
        "enterprise": report.get("enterprise") if report else False,
        "valid_until": valid_until,
        "attempts": attempts,
        "timings": timings,
        "latency_ms": timings["total_ms"],
    }

    if submit:
        target = submit_url or url
        fields = dict(extra_fields or {})
        if action_field and action_name:
            fields[action_field] = action_name
        emit("submit", {"url": target})
        resp = post_with_token(
            target, fields, token_field=response_field, token=token,
            session=session, user_agent=agent,
            captcha_type=chosen_variant,
        )
        result["submit"] = {
            "url": target,
            "status": resp.status_code,
            "final_url": resp.url,
            "body_len": len(resp.text),
        }

    emit("solved", {"url": url, "type": chosen_variant,
                    "provider": chosen_provider,
                    "token_len": len(token),
                    "latency_ms": result["latency_ms"]})
    return result


def siteverify(token: str, secret: str | None = None,
               remote_ip: str | None = None,
               captcha_type: str = "recaptcha",
               sitekey: str | None = None) -> dict[str, Any]:
    variant = variant_for_type(captcha_type)
    family = variant_family(variant) or "recaptcha"
    endpoint = SITEVERIFY_ENDPOINTS.get(variant)
    if endpoint is None:
        endpoint = SITEVERIFY_ENDPOINTS.get(family, SITEVERIFY_ENDPOINTS["recaptcha"])

    payload = {"response": token}
    if secret:
        payload["secret"] = secret
    if remote_ip:
        payload["remoteip"] = remote_ip
    if sitekey:
        payload["sitekey"] = sitekey
    resp = requests.post(endpoint, data=payload, timeout=30)
    resp.raise_for_status()
    try:
        parsed = resp.json()
    except ValueError as exc:
        raise RuntimeError(
            f"siteverify returned non-JSON (HTTP {resp.status_code}): "
            f"{resp.text[:200]}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError(
            f"siteverify returned an unexpected payload: {parsed!r}")
    verdict: dict[str, Any] = parsed
    verdict.setdefault("score", None)
    verdict.setdefault("action", None)
    verdict.setdefault("hostname", None)
    verdict["_provider"] = family
    return verdict


def post_with_token(url: str, fields: dict[str, Any],
                    token_field: str | None = None,
                    token: str | None = None,
                    session: requests.Session | None = None,
                    user_agent: str | None = None, timeout: int = 30,
                    captcha_type: str = "recaptcha") -> requests.Response:
    if token is None:
        raise ValueError("token required")
    if token_field is None:
        token_field = variant_token_field(variant_for_type(captcha_type))
    poster = session or requests
    data = dict(fields)
    data[token_field] = token
    headers = {"user-agent": user_agent or DEFAULT_UA}
    headers.setdefault("x-requested-with", "XMLHttpRequest")
    return poster.post(url, data=data, headers=headers, timeout=timeout)


CACHE_TTL_S = 60.0
CACHE_MAX_ENTRIES = 256
SERVICE_NAME = "captcha-solver"
SERVICE_VERSION = "4.0.0"


def token_cache_key(url: str, sitekey: str | None, variant: str,
                    proxy: Any | None, provider: str = "auto",
                    variant_fallback: bool = True,
                    provider_fallback: bool = True) -> str:
    return "|".join([url or "", sitekey or "", variant or "auto",
                     str(proxy or ""), provider or "auto",
                     "vf1" if variant_fallback else "vf0",
                     "pf1" if provider_fallback else "pf0"])


CACHE = TTLCache(CACHE_TTL_S, CACHE_MAX_ENTRIES)


def _strip_html(report: dict[str, Any]) -> dict[str, Any]:
    trimmed = {k: v for k, v in report.items() if k != "html"}
    trimmed["html_len"] = len(report.get("html") or "")
    return trimmed


def _error_payload(exc: BaseException) -> dict[str, Any]:
    return {
        "ok": False,
        "error": str(exc),
        "error_type": type(exc).__name__,
    }


def _health_payload() -> dict[str, Any]:
    payload: dict[str, Any] = {
        "service": SERVICE_NAME,
        "version": SERVICE_VERSION,
        "api_key_present": False,
        "render_available": False,
        "upstream": {"reachable": False},
        "gate": gate_snapshot(),
        "cache": CACHE.stats(),
        "probe_cache": PROBE_CACHE.stats(),
        "sitekey_cache": SITEKEY_CACHE.stats(),
        "metrics": METRICS.snapshot(),
    }
    payload["providers"] = {}
    for name in PROVIDER_NAMES:
        entry: dict[str, Any] = {"configured": False}
        try:
            solver = get_provider_solver(name, timeout=10)
            entry["configured"] = True
            try:
                entry["status"] = solver.status()
                entry["reachable"] = True
                credit = entry["status"].get("credit")
                if credit is not None:
                    entry["credit"] = credit
            except Exception as exc:
                entry["reachable"] = False
                entry["error"] = f"{type(exc).__name__}: {exc}"
        except Exception as exc:
            entry["error"] = f"{type(exc).__name__}: {exc}"
        payload["providers"][name] = entry

    try:
        payload["api_key_present"] = bool(load_api_key())
    except Exception as exc:
        payload["api_key_error"] = f"{type(exc).__name__}: {exc}"
        return payload

    try:
        solver = get_solver(timeout=10)
        upstream = solver.status()
        payload["upstream"] = {"reachable": True, "status": upstream}
        if "credit" in upstream:
            payload["balance"] = upstream["credit"]
    except Exception as exc:
        payload["upstream"] = {
            "reachable": False,
            "error": f"{type(exc).__name__}: {exc}",
        }
    return payload


# ---------------------------------------------------------------------------
# HTTP layer - FastAPI only, no CLI and no argument parsing anywhere
# ---------------------------------------------------------------------------


class SolveOptions(BaseModel):
    """Every knob the solve path understands."""

    sitekey: str | None = None
    type: str = "auto"
    user_agent: str | None = None
    timeout: int = 300
    stall_timeout: float = 0.0
    proxy: str | dict[str, Any] | None = None
    proxy_type: str | None = None
    api_key: str | None = None
    action: str | None = None
    score: float | None = None
    theme: str | None = None
    s_data: str | None = None
    rqdata: str | None = None
    secret: str | None = None
    submit: bool = False
    submit_url: str | None = None
    extra_fields: dict[str, Any] | None = None
    max_attempts: int = 4
    jobs: int = 1
    render: bool = True
    provider: str = "auto"
    fallback: bool = True
    variant_fallback: bool | None = None
    provider_fallback: bool | None = None
    no_cache: bool = False

    @field_validator("type")
    @classmethod
    def _validate_type(cls, value: str) -> str:
        normalize_type(value)
        return (value or "auto").strip().lower()

    @field_validator("provider")
    @classmethod
    def _validate_provider(cls, value: str) -> str:
        name = (value or "auto").strip().lower()
        if name != "auto" and name not in PROVIDER_NAMES:
            raise ValueError(
                f"unknown provider {value!r} - use one of: "
                + ", ".join(PROVIDER_NAMES))
        return name

    @field_validator("timeout")
    @classmethod
    def _validate_timeout(cls, value: int) -> int:
        if not 5 <= value <= 1800:
            raise ValueError("timeout must be between 5 and 1800 seconds")
        return value

    @field_validator("jobs", "max_attempts")
    @classmethod
    def _validate_positive(cls, value: int) -> int:
        if value < 1:
            raise ValueError("value must be 1 or more")
        return value


class SolveRequest(SolveOptions):
    url: str

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        if not (value or "").strip():
            raise ValueError("url is required")
        return value.strip()


class BulkSolveRequest(SolveOptions):
    urls: list[str] | None = None
    file: str | None = None
    concurrency: int = 1

    @field_validator("concurrency")
    @classmethod
    def _validate_concurrency(cls, value: int) -> int:
        if not 1 <= value <= 128:
            raise ValueError("concurrency must be between 1 and 128")
        return value


class VerifyRequest(BaseModel):
    token: str
    secret: str | None = None
    remote_ip: str | None = None
    type: str = "recaptcha"
    sitekey: str | None = None

    @field_validator("type")
    @classmethod
    def _validate_type(cls, value: str) -> str:
        normalize_type(value)
        return (value or "recaptcha").strip().lower()

    @field_validator("token")
    @classmethod
    def _validate_token(cls, value: str) -> str:
        if not (value or "").strip():
            raise ValueError("token is required")
        return value.strip()


class ProxyRequest(BaseModel):
    proxy: str
    proxy_type: str = "http"
    timeout: int = 8

    @field_validator("proxy")
    @classmethod
    def _validate_proxy(cls, value: str) -> str:
        if not (value or "").strip():
            raise ValueError("proxy is required")
        return value.strip()


def _solve_kwargs(payload: SolveOptions) -> dict[str, Any]:
    return {
        "sitekey": payload.sitekey,
        "captcha_type": payload.type,
        "user_agent": payload.user_agent,
        "timeout": payload.timeout,
        "stall_timeout": payload.stall_timeout,
        "proxy": payload.proxy,
        "proxy_type": payload.proxy_type,
        "api_key": payload.api_key,
        "action": payload.action,
        "score": payload.score,
        "theme": payload.theme,
        "s_data": payload.s_data,
        "rqdata": payload.rqdata,
        "secret": payload.secret,
        "submit": payload.submit,
        "submit_url": payload.submit_url,
        "extra_fields": payload.extra_fields,
        "max_attempts": payload.max_attempts,
        "parallel_jobs": payload.jobs,
        "render": payload.render,
        "provider": payload.provider,
        "fallback": payload.fallback,
        "variant_fallback": payload.variant_fallback,
        "provider_fallback": payload.provider_fallback,
    }


def _effective_fallback(payload: SolveOptions) -> tuple[bool, bool]:
    variant_fallback = (payload.fallback if payload.variant_fallback is None
                        else payload.variant_fallback)
    provider_fallback = (payload.fallback if payload.provider_fallback is None
                         else payload.provider_fallback)
    return bool(variant_fallback), bool(provider_fallback)


def _sse(event: str, data: dict[str, Any]) -> str:
    return f"event: {event}\ndata: {json.dumps(data, default=str)}\n\n"


def create_app() -> FastAPI:
    service = FastAPI(
        title="Captcha Solver",
        version=SERVICE_VERSION,
        description=(
            "reCAPTCHA / hCaptcha / Cloudflare Turnstile detection and "
            "solving service. Detection reads the page, the inline scripts "
            "and the external bundles; solving walks a provider ladder with "
            "a sibling-endpoint fallback."
        ),
    )

    @service.exception_handler(StarletteHTTPException)
    async def _http_error(_request: Request,
                          exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"ok": False, "error": str(exc.detail),
                     "error_type": "HTTPException"},
            headers=getattr(exc, "headers", None),
        )

    @service.exception_handler(RequestValidationError)
    async def _validation_error(_request: Request,
                                 exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=422,
            content={"ok": False, "error": "request body failed validation",
                     "error_type": "ValidationError",
                     "details": json.loads(json.dumps(exc.errors(),
                                                      default=str))},
        )

    @service.exception_handler(Exception)
    async def _unhandled(_request: Request, exc: Exception) -> JSONResponse:
        LOGGER.exception("unhandled error")
        return JSONResponse(status_code=500, content=_error_payload(exc))

    @service.get("/")
    def index() -> dict[str, Any]:
        return {
            "service": SERVICE_NAME,
            "version": SERVICE_VERSION,
            "endpoints": [
                "GET  /",
                "GET  /health",
                "GET  /metrics",
                "GET  /detect?url=",
                "GET  /keys?url=&type=",
                "POST /solve",
                "POST /solve/bulk",
                "POST /solve/stream",
                "POST /solve/bulk/stream",
                "POST /verify",
                "GET  /proxy?proxy=",
                "POST /proxy",
            ],
            "types": sorted(set(TYPE_ALIASES.values())),
            "providers": list(PROVIDER_NAMES),
            "docs": "/docs",
        }

    @service.get("/health")
    def health() -> dict[str, Any]:
        payload = _health_payload()
        with contextlib.suppress(Exception):
            payload["render_available"] = render_available()
        return payload

    @service.get("/metrics")
    def metrics() -> dict[str, Any]:
        snapshot = METRICS.snapshot()
        snapshot["cache"] = CACHE.stats()
        snapshot["probe_cache"] = PROBE_CACHE.stats()
        snapshot["sitekey_cache"] = SITEKEY_CACHE.stats()
        snapshot["gate"] = gate_snapshot()
        return snapshot

    @service.get("/detect")
    def detect(url: str = Query(..., min_length=1),
               render: bool = True,
               timeout: int = Query(PROBE_TIMEOUT, ge=1, le=120)) -> dict[str, Any]:
        try:
            report = probe_captcha_page(normalize_target(url),
                                        timeout=timeout, render=render)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        payload = _strip_html(report)
        payload["ok"] = True
        return payload

    @service.get("/keys")
    def keys(url: str = Query(..., min_length=1),
             captcha_type: str = Query("auto", alias="type"),
             render: bool = True) -> dict[str, Any]:
        try:
            report = probe_captcha_page(normalize_target(url), render=render)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        candidates = report.get("candidates") or []
        ranked = rank_candidates(candidates, captcha_type)
        return {
            "ok": True,
            "url": report.get("url"),
            "detected_type": report.get("type"),
            "widget": report.get("widget"),
            "selected": ranked[0] if ranked else None,
            "count": len(ranked),
            "candidates": ranked,
        }

    @service.post("/solve")
    def solve(payload: SolveRequest) -> JSONResponse:
        try:
            url = normalize_target(payload.url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        variant_fallback, provider_fallback = _effective_fallback(payload)
        cache_key = token_cache_key(url, payload.sitekey, payload.type,
                                    payload.proxy, payload.provider,
                                    variant_fallback, provider_fallback)
        if not payload.no_cache:
            cached = CACHE.get(cache_key)
            if cached is not None:
                hit = dict(cached)
                hit["cached"] = True
                hit["ok"] = True
                return JSONResponse(hit)

        try:
            result = solve_captcha(url, **_solve_kwargs(payload))
        except RateLimited as exc:
            retry = max(1, round(exc.retry_after))
            return JSONResponse(
                status_code=429,
                content={**_error_payload(exc), "retry_after_s": retry},
                headers={"Retry-After": str(retry)},
            )
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        CACHE.put(cache_key, result)
        out = dict(result)
        out["cached"] = False
        out["ok"] = True
        return JSONResponse(out)

    @service.post("/solve/bulk")
    def solve_bulk(payload: BulkSolveRequest) -> dict[str, Any]:
        targets = _bulk_targets(payload)
        concurrency = max(1, min(payload.concurrency, 64))

        def run(entry: str) -> dict[str, Any]:
            try:
                target = normalize_target(str(entry))
            except ValueError as exc:
                return {"url": str(entry), "ok": False, "error": str(exc)}
            try:
                return solve_captcha(target, **_solve_kwargs(payload))
            except RateLimited as exc:
                return {
                    "url": target,
                    "ok": False,
                    "error": str(exc),
                    "retry_after_s": max(1, round(exc.retry_after)),
                }
            except Exception as exc:
                return {
                    "url": target,
                    "ok": False,
                    "error": f"{type(exc).__name__}: {exc}",
                }

        if concurrency == 1 or len(targets) == 1:
            results = [run(entry) for entry in targets]
        else:
            with ThreadPoolExecutor(max_workers=concurrency,
                                    thread_name_prefix="bulk") as pool:
                results = list(pool.map(run, targets))

        failures = sum(1 for item in results if not item.get("ok"))
        return {
            "ok": failures == 0,
            "total": len(results),
            "failed": failures,
            "results": results,
        }

    @service.post("/solve/stream")
    async def solve_stream(payload: SolveRequest) -> StreamingResponse:
        """Solve one target and stream progress as server-sent events.

        The solve itself stays synchronous - it runs on a worker thread -
        while the transport streams every stage as it happens.
        """
        try:
            url = normalize_target(payload.url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        loop = asyncio.get_running_loop()
        events: asyncio.Queue[str | None] = asyncio.Queue()

        def on_progress(stage: str, data: dict[str, Any]) -> None:
            loop.call_soon_threadsafe(events.put_nowait, _sse(stage, data))

        def worker() -> None:
            try:
                with progress_scope(on_progress):
                    result = solve_captcha(url, **_solve_kwargs(payload))
                loop.call_soon_threadsafe(events.put_nowait,
                                          _sse("result", result))
            except RateLimited as exc:
                loop.call_soon_threadsafe(
                    events.put_nowait,
                    _sse("error", {**_error_payload(exc),
                                   "retry_after_s": max(1, round(exc.retry_after))}))
            except Exception as exc:
                loop.call_soon_threadsafe(events.put_nowait,
                                          _sse("error", _error_payload(exc)))
            finally:
                loop.call_soon_threadsafe(events.put_nowait, None)

        async def stream() -> AsyncIterator[str]:
            task = loop.run_in_executor(None, worker)
            try:
                while True:
                    chunk = await events.get()
                    if chunk is None:
                        break
                    yield chunk
            finally:
                with contextlib.suppress(Exception):
                    await task

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache",
                     "X-Accel-Buffering": "no",
                     "Connection": "keep-alive"},
        )

    @service.post("/solve/bulk/stream")
    async def solve_bulk_stream(payload: BulkSolveRequest) -> StreamingResponse:
        """Solve many targets, streaming one event per finished target."""
        targets = _bulk_targets(payload)
        concurrency = max(1, min(payload.concurrency, 64))
        loop = asyncio.get_running_loop()
        events: asyncio.Queue[str | None] = asyncio.Queue()

        def run(entry: str) -> dict[str, Any]:
            try:
                target = normalize_target(str(entry))
            except ValueError as exc:
                return {"url": str(entry), "ok": False, "error": str(exc)}
            try:
                return solve_captcha(target, **_solve_kwargs(payload))
            except RateLimited as exc:
                return {
                    "url": target,
                    "ok": False,
                    "error": str(exc),
                    "retry_after_s": max(1, round(exc.retry_after)),
                }
            except Exception as exc:
                return {
                    "url": target,
                    "ok": False,
                    "error": f"{type(exc).__name__}: {exc}",
                }

        def worker() -> None:
            try:
                if concurrency == 1 or len(targets) == 1:
                    for entry in targets:
                        loop.call_soon_threadsafe(events.put_nowait,
                                                  _sse("target", run(entry)))
                else:
                    with ThreadPoolExecutor(max_workers=concurrency,
                                            thread_name_prefix="bulk") as pool:
                        for item in pool.map(run, targets):
                            loop.call_soon_threadsafe(events.put_nowait,
                                                      _sse("target", item))
            finally:
                loop.call_soon_threadsafe(events.put_nowait, None)

        async def stream() -> AsyncIterator[str]:
            task = loop.run_in_executor(None, worker)
            try:
                while True:
                    chunk = await events.get()
                    if chunk is None:
                        break
                    yield chunk
            finally:
                with contextlib.suppress(Exception):
                    await task

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache",
                     "X-Accel-Buffering": "no",
                     "Connection": "keep-alive"},
        )

    @service.post("/verify")
    def verify(payload: VerifyRequest) -> dict[str, Any]:
        try:
            verdict = siteverify(
                payload.token,
                secret=payload.secret,
                remote_ip=payload.remote_ip,
                captcha_type=payload.type,
                sitekey=payload.sitekey,
            )
        except Exception as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        return {"ok": True, "verdict": verdict}

    @service.get("/proxy")
    def proxy_get(proxy: str = Query(..., min_length=1),
                  proxy_type: str = "http",
                  timeout: int = Query(8, ge=1, le=60)) -> dict[str, Any]:
        return _proxy_report(proxy, proxy_type, timeout)

    @service.post("/proxy")
    def proxy_post(payload: ProxyRequest) -> dict[str, Any]:
        return _proxy_report(payload.proxy, payload.proxy_type, payload.timeout)

    return service


def _bulk_targets(payload: BulkSolveRequest) -> list[str]:
    if payload.urls:
        return [str(entry) for entry in payload.urls]
    if payload.file:
        try:
            return load_target_file(payload.file)
        except (OSError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    raise HTTPException(status_code=400,
                        detail="urls list or file path required")


def _proxy_report(proxy: str, proxy_type: str, timeout: int) -> dict[str, Any]:
    try:
        parsed = parse_proxy(proxy, scheme=proxy_type)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    ok, detail = probe_proxy(parsed, timeout=timeout)
    return {
        "ok": ok,
        "proxy": proxy_url(parsed),
        "status": "ok" if ok else "fail",
        "detail": detail,
    }


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        app,
        host=os.environ.get("CAPTCHA_SOLVER_HOST", "127.0.0.1"),
        port=int(os.environ.get("CAPTCHA_SOLVER_PORT", "8080")),
        log_level=os.environ.get("CAPTCHA_SOLVER_LOG_LEVEL", "info"),
    )
