# CapSolve — reCAPTCHA / hCaptcha / Turnstile detection and solving service

One file, one process, one HTTP surface. `captcha_solver.py` detects the captcha on a
page, hands the sitekey to a paid solving provider, and returns the token as a plain
string.

**Architecture in one line:** no browser automation is required — the sitekey is
extracted from raw HTML, inline scripts and external script bundles with regex, and the
challenge is solved server-side by the provider API. Playwright is only an optional
second pass for pages that build their widget client-side.

```
client ──▶ /solve ──▶ [1] probe page (requests + regex, optional render pass)
                    ──▶ [2] rank + validate sitekeys
                    ──▶ [3] submit job to the provider
                    ──▶ [4] poll until token or deadline
                    ──▶ [5] optional siteverify + optional POST-back
                    ──▶ [6] return the token
```

There is **no CLI and no argparse** in this tool. Every knob is an HTTP field or an
environment variable.

---

## 1. Requirements

```bash
pip install -r requirements.txt
```

Runtime deps actually used by `captcha_solver.py`:

| Package | Used for |
|---|---|
| `fastapi` | the HTTP layer, request models |
| `uvicorn` | the ASGI server |
| `pydantic` | body validation (`SolveOptions` and friends) |
| `requests` | page fetch, provider calls, proxy probes |

`requests[socks]` is needed only if you route traffic through a SOCKS proxy.

Optional:

| Package | Used for |
|---|---|
| `playwright` | the render pass, only when the page hides its key behind client-side JS |

Files that must sit next to the module:

| File | Purpose |
|---|---|
| `captcha_solver.py` | the whole service — detection, solving, HTTP surface |
| `NopechaApiKey.txt` | Nopecha API key (required for the default provider) |
| `TwoCaptchaApiKey.txt` | 2Captcha API key (optional, second provider) |
| `DevMeroApiKey.txt` | Dev-Mero API key (optional, third provider) |

---

## 2. API keys and environment

Every key is resolved **environment first, file second**. The file is read from the
first non-empty, non-`#` line, searched next to the working directory and next to the
module. Files are re-read whenever their mtime moves, so a rotated key is picked up
without a restart.

| Provider | Env var | File |
|---|---|---|
| Nopecha | `NOPECHA_KEY` | `NopechaApiKey.txt` |
| 2Captcha | `TWOCAPTCHA_KEY` | `TwoCaptchaApiKey.txt` |
| Dev-Mero | `DEV_MERO_KEY` | `DevMeroApiKey.txt` |

A missing key raises `RuntimeError: no nopecha api key found (NopechaApiKey.txt)` at
the point of use, not at import time — the service still boots and `/health` reports
which providers are configured.

Verification secrets, if you want the service to run `siteverify` itself:

| Family | Env var |
|---|---|
| reCAPTCHA | `RECAPTCHA_SECRET` |
| hCaptcha | `HCAPTCHA_SECRET` |
| Turnstile | `TURNSTILE_SECRET` |

Server knobs:

| Env var | Default | Meaning |
|---|---|---|
| `CAPTCHA_SOLVER_HOST` | `127.0.0.1` | bind address for the built-in entry point |
| `CAPTCHA_SOLVER_PORT` | `8080` | bind port for the built-in entry point |
| `CAPTCHA_SOLVER_LOG_LEVEL` | `info` | uvicorn log level |

---

## 3. Running the service

```bash
# built-in entry point — reads host/port from the env vars above
python captcha_solver.py

# or drive uvicorn yourself
uvicorn captcha_solver:app --host 127.0.0.1 --port 8080
```

Interactive API docs are served by FastAPI:

```
http://127.0.0.1:8080/docs
```

Health check once it is up:

```bash
curl -s http://127.0.0.1:8080/health | jq
```

---

## 4. HTTP surface

| Method | Path | Purpose |
|---|---|---|
| GET | `/` | service index — endpoints, types, providers |
| GET | `/health` | upstream reachability, balance, gate state, cache stats |
| GET | `/metrics` | latency windows and counters |
| GET | `/detect?url=` | probe a page and report the captcha |
| GET | `/keys?url=&type=` | every captcha key on a page, ranked |
| POST | `/solve` | solve the captcha on one page |
| POST | `/solve/bulk` | solve many pages, one verdict each |
| POST | `/solve/stream` | one page, server-sent progress events |
| POST | `/solve/bulk/stream` | many pages, one event per finished target |
| POST | `/verify` | siteverify a token against the vendor |
| GET | `/proxy?proxy=` | check a proxy tunnel |
| POST | `/proxy` | check a proxy tunnel |

Errors are uniform:

```json
{"ok": false, "error": "no captcha key found on https://example.com", "error_type": "RuntimeError"}
```

Status codes: `400` for a bad request body or an unreadable target, `422` for a body
that fails validation (with a `details` array), `429` when the provider is rate
limiting (with `Retry-After` and `retry_after_s`), `502` when the page fetch or the
provider failed.

### 4.1 `GET /`

```bash
curl -s http://127.0.0.1:8080/ | jq
```

```json
{
  "service": "captcha-solver",
  "version": "4.0.0",
  "endpoints": ["GET  /", "GET  /health", "..."],
  "types": ["hcaptcha", "hcaptcha_enterprise", "recaptcha", "..."],
  "providers": ["nopecha", "2captcha", "dev-mero"],
  "docs": "/docs"
}
```

### 4.2 `GET /health`

```bash
curl -s http://127.0.0.1:8080/health | jq
```

```json
{
  "service": "captcha-solver",
  "version": "4.0.0",
  "api_key_present": true,
  "render_available": false,
  "upstream": {"reachable": true, "status": {"credit": 412.5}},
  "balance": 412.5,
  "providers": {
    "nopecha": {"configured": true, "reachable": true, "credit": 412.5},
    "2captcha": {"configured": false, "error": "RuntimeError: no 2captcha api key found"},
    "dev-mero": {"configured": false}
  },
  "gate": {"default": {"cooling_down": false, "remaining_s": 0.0, "strikes": 0}},
  "cache": {"entries": 30, "hits": 12, "misses": 30, "ttl_s": 60.0},
  "probe_cache": {"...": "..."},
  "sitekey_cache": {"...": "..."}
}
```

`render_available: false` means Playwright is not installed — the static detection
pass still works, client-side-built widgets will not be found.

### 4.3 `GET /metrics`

```bash
curl -s http://127.0.0.1:8080/metrics | jq
```

Returns uptime, per-stage latency windows (min / p50 / p95 / max), counters
(`probe`, `probe_cache_hit`, `sitekey_cache_hit`, …), the rate-gate snapshot and the
three cache snapshots. This is the endpoint to watch while tuning.

### 4.4 `GET /detect`

Probes a page and reports what is on it. No credits are spent.

```bash
curl -s "http://127.0.0.1:8080/detect?url=https://example.com/checkout" | jq
```

```json
{
  "ok": true,
  "url": "https://example.com/checkout",
  "http_status": 200,
  "sitekey": "6Lc...",
  "sitekeys": ["6Lc..."],
  "candidates": [{"key": "6Lc...", "variant": "recaptcha", "source": "html", "shape": "recaptcha"}],
  "type": "recaptcha",
  "widget": "checkbox",
  "enterprise": false,
  "source": "html",
  "source_url": null,
  "recaptcha_urls": ["https://www.google.com/recaptcha/api.js"],
  "hcaptcha_urls": [],
  "turnstile_urls": [],
  "script_count": 0,
  "action": null,
  "action_field": null,
  "response_field": "g-recaptcha-response",
  "is_v3": false,
  "is_invisible": false,
  "rqdata": null,
  "hcaptcha_host": null,
  "turnstile_action": null,
  "turnstile_cdata": null,
  "turnstile_chl_page_data": null,
  "turnstile_appearance": null,
  "turnstile_mode": null,
  "html_len": 48213,
  "latency_ms": 214.7
}
```

The raw `html` is stripped from the response; `html_len` is kept so you can see how
much was fetched.

Query parameters:

| Param | Default | Meaning |
|---|---|---|
| `url` | required | target page; a bare host gets `https://` prepended |
| `render` | `true` | allow the Playwright pass when static detection finds nothing |
| `timeout` | `8` | page fetch timeout, 1–120 s |

### 4.5 `GET /keys`

Same probe, but every key on the page is ranked and the winning one is marked.

```bash
curl -s "http://127.0.0.1:8080/keys?url=https://example.com/checkout&type=auto" | jq
```

```json
{
  "ok": true,
  "url": "https://example.com/checkout",
  "detected_type": "recaptcha",
  "widget": "checkbox",
  "selected": {"key": "6Lc...", "variant": "recaptcha", "shape": "recaptcha"},
  "count": 1,
  "candidates": [{"key": "6Lc...", "variant": "recaptcha", "shape": "recaptcha"}]
}
```

`type` narrows the ranking — pass `hcaptcha` or `turnstile` when the page carries a
key of another family too.

### 4.6 `POST /solve`

```bash
curl -s -X POST http://127.0.0.1:8080/solve \
  -H 'content-type: application/json' \
  -d '{"url": "https://example.com/checkout", "type": "auto"}' | jq
```

```json
{
  "ok": true,
  "cached": false,
  "url": "https://example.com/checkout",
  "type": "recaptcha3",
  "label": "v3 badge",
  "provider": "nopecha",
  "fallback_used": false,
  "sitekey": "6Lc...",
  "token": "03AGdBq25...",
  "token_len": 1234,
  "token_sha": "9f2c1a77b0d4",
  "score": 0.9,
  "score_source": "siteverify",
  "action": "checkout",
  "action_field": "action",
  "response_field": "g-recaptcha-response",
  "widget": "badge",
  "enterprise": false,
  "valid_until": 1763500000.0,
  "attempts": [
    {"provider": "nopecha", "sitekey": "6Lc...", "variant": "recaptcha3", "ok": true, "fallback": false}
  ],
  "timings": {"probe_ms": 214.7, "submit_ms": 82.1, "wait_ms": 5210.4, "total_ms": 5507.2},
  "latency_ms": 5507.2
}
```

Field notes:

| Field | Meaning |
|---|---|
| `type` | the variant that actually produced the token, after fallback |
| `provider` | the provider that produced the token |
| `fallback_used` | `true` when the first rung of the ladder failed |
| `score` / `score_source` | v3 score; `siteverify` when a secret was available, `needs-secret` otherwise |
| `action_field` / `response_field` | the form field names the page expects |
| `attempts` | one entry per rung, in order — this is the debugging surface |
| `timings` | where the seconds went: probe, submit, wait, total |
| `cached` | `true` when the answer came from the 60 s token cache |
| `submit` | present only when `submit: true` — status and final URL of the POST-back |

Post the token back to the site in the same call:

```bash
curl -s -X POST http://127.0.0.1:8080/solve \
  -H 'content-type: application/json' \
  -d '{
        "url": "https://example.com/checkout",
        "type": "turnstile",
        "submit": true,
        "submit_url": "https://example.com/checkout",
        "extra_fields": {"email": "dj@example.com"}
      }' | jq
```

### 4.7 `POST /solve/bulk`

```bash
curl -s -X POST http://127.0.0.1:8080/solve/bulk \
  -H 'content-type: application/json' \
  -d '{"urls": ["https://a.example", "https://b.example"], "concurrency": 4}' | jq
```

Targets can also come from a file — one target per line, `#` comments and blank lines
ignored, bare hosts accepted:

```bash
curl -s -X POST http://127.0.0.1:8080/solve/bulk \
  -H 'content-type: application/json' \
  -d '{"file": "targets.txt", "concurrency": 8}' | jq
```

```json
{
  "ok": false,
  "total": 2,
  "failed": 1,
  "results": [
    {"url": "https://a.example", "ok": true, "token": "03AGdBq25...", "...": "..."},
    {"url": "https://b.example", "ok": false, "error": "no captcha key found on https://b.example"}
  ]
}
```

`ok` is `true` only when every target succeeded. `concurrency` accepts 1–128 and is
clamped to 64 workers.

### 4.8 `POST /solve/stream`

Same body as `/solve`, but the answer arrives as server-sent events while the solve is
still running.

```bash
curl -N -X POST http://127.0.0.1:8080/solve/stream \
  -H 'content-type: application/json' \
  -d '{"url": "https://example.com/checkout"}'
```

```
event: probe
data: {"url": "https://example.com/checkout", "type": "recaptcha3", "sitekey": "6Lc...", "candidates": 1}

event: verify
data: {"variant": "recaptcha3"}

event: solved
data: {"url": "https://example.com/checkout", "type": "recaptcha3", "provider": "nopecha", "token_len": 1234, "latency_ms": 5507.2}

event: result
data: {"url": "https://example.com/checkout", "ok": true, "token": "03AGdBq25...", "...": "..."}
```

Event names: `probe`, `attempt`, `poll`, `verify`, `submit`, `solved`, `result`, `error`.
`poll` fires on every provider poll tick, `attempt` on every rung of the fallback
ladder. On failure the stream ends with an `error` event instead of `result`.

### 4.9 `POST /solve/bulk/stream`

Same body as `/solve/bulk`. One `target` event per finished target, in completion
order.

```
event: target
data: {"url": "https://a.example", "ok": true, "token": "03AGdBq25..."}

event: target
data: {"url": "https://b.example", "ok": false, "error": "..."}
```

### 4.10 `POST /verify`

```bash
curl -s -X POST http://127.0.0.1:8080/verify \
  -H 'content-type: application/json' \
  -d '{"token": "03AGdBq25...", "type": "recaptcha", "secret": "6Lc..."}' | jq
```

```json
{"ok": true, "verdict": {"success": true, "score": 0.9, "action": "checkout"}}
```

`secret` is optional — without it the env var for the family is used, and without
either the vendor rejects the call. `remote_ip` and `sitekey` are passed through when
present.

### 4.11 `GET|POST /proxy`

```bash
curl -s "http://127.0.0.1:8080/proxy?proxy=http://user:pass@1.2.3.4:8080" | jq
```

```json
{"ok": true, "proxy": "http://user:pass@1.2.3.4:8080", "status": "ok", "detail": "http 200 via tunnel"}
```

Accepted proxy forms:

```
host:port
user:pass@host:port
ip:port:user:pass
scheme://host:port
```

Schemes: `http`, `https`, `socks4`, `socks5`. The `proxy_type` field on `/solve`
overrides the scheme embedded in the string.

---

## 5. `/solve` parameters

| Field | Type | Default | Meaning |
|---|---|---|---|
| `url` | string | required | target page |
| `sitekey` | string | `null` | skip detection and use this key |
| `type` | string | `auto` | captcha family/variant, see §6 |
| `provider` | string | `auto` | `nopecha`, `2captcha`, `dev-mero`, or `auto` |
| `fallback` | bool | `true` | master switch for both fallback ladders |
| `variant_fallback` | bool | inherits `fallback` | try the sibling endpoint |
| `provider_fallback` | bool | inherits `fallback` | try the next provider |
| `timeout` | int | `300` | total solve deadline, 5–1800 s |
| `stall_timeout` | float | `0.0` | give up if the provider goes quiet this long |
| `max_attempts` | int | `4` | how many ranked sitekeys to try |
| `jobs` | int | `1` | parallel provider jobs for the same key (Nopecha only) |
| `render` | bool | `true` | allow the Playwright pass during detection |
| `proxy` | string/object | `null` | proxy for the provider call |
| `proxy_type` | string | `null` | `http`, `https`, `socks4`, `socks5` |
| `api_key` | string | `null` | per-request provider key, overrides the file/env |
| `user_agent` | string | `null` | UA used for the probe and the provider job |
| `action` | string | `null` | v3 action name |
| `score` | float | `null` | v3 score hint |
| `theme` | string | `null` | hCaptcha theme |
| `s_data` | string | `null` | hCaptcha `sData` |
| `rqdata` | string | `null` | hCaptcha `rqdata` |
| `secret` | string | `null` | verification secret, enables the built-in siteverify |
| `submit` | bool | `false` | POST the token back to the site |
| `submit_url` | string | `null` | where to POST it back (defaults to `url`) |
| `extra_fields` | object | `null` | extra form fields for the POST-back |
| `no_cache` | bool | `false` | bypass the 60 s token cache |

---

## 6. Types and providers

### Types

| Value | Meaning |
|---|---|
| `auto` | detect the family from the page and the key shape |
| `recaptcha` (aliases `v2`, `checkbox`, `box`) | reCAPTCHA v2 checkbox |
| `recaptcha_invisible` (alias `invisible`, `v2invisible`) | reCAPTCHA v2 invisible |
| `recaptcha3` (alias `v3`) | reCAPTCHA v3 badge |
| `recaptcha_enterprise` (alias `enterprise`, `v2enterprise`) | reCAPTCHA Enterprise v2 |
| `recaptcha_enterprise3` (alias `enterprise3`, `v3enterprise`) | reCAPTCHA Enterprise v3 |
| `hcaptcha` (alias `hc`) | hCaptcha checkbox |
| `hcaptcha_enterprise` | hCaptcha Enterprise |
| `turnstile` (alias `cf`, `cfturnstile`) | Cloudflare Turnstile |

Aliases are matched after stripping spaces, underscores and dashes, so `recaptcha-v3`,
`recaptcha_v3` and `recaptchav3` all land on the same variant. An unknown value is
rejected with `422`.

The form field the token goes into:

| Variant | Field |
|---|---|
| reCAPTCHA (all) | `g-recaptcha-response` |
| hCaptcha | `h-captcha-response` |
| Turnstile | `cf-turnstile-response` |

### Providers

| Provider | Endpoint | Notes |
|---|---|---|
| `nopecha` | `api.nopecha.com` | default, supports `jobs` racing |
| `2captcha` | `2captcha.com` | second rung |
| `dev-mero` | `solver.dev-mero.com` | third rung |

With `provider: "auto"` and fallback on, the chain is `nopecha → 2captcha → dev-mero`.
With `provider: "auto"` and `fallback: false`, only Nopecha is used.

---

## 7. Detection, fallback and retry

**Detection order.** The page is fetched with `requests`, then scanned for keys:

1. widget markup and inline `data-sitekey` attributes;
2. candidates collected from the raw text (regex over the whole document);
3. external script bundles, fetched and scanned — this is where a lot of
   dynamically-injected keys live;
4. the optional Playwright render pass, only when steps 1–3 found nothing.

The family is resolved from the key shape as well as the markup, so a page carrying
two widgets at once still resolves the right endpoint for the key that was picked.

**Variant fallback.** Nopecha rejects a v3 key sent to `/v1/token/recaptcha2` with
"Invalid reCAPTCHA sitekey". The solver does not die on it — it walks the sibling
endpoint (`recaptcha2 ↔ recaptcha3`). Set `variant_fallback: false` to make a bad
variant a hard failure instead.

**Provider fallback.** If the whole variant ladder fails, the next provider is tried
with the same key. Set `provider_fallback: false` to pin one provider.

**Attempts.** Up to `max_attempts` ranked sitekeys are tried per variant rung. The
`attempts` array in the response records every rung: provider, sitekey, variant, `ok`,
and — on failure — `error` plus a `fallback` tag naming the ladder that was taken
(`variant` or `provider`). A successful rung carries `fallback: true` when it was not
the first one tried.

**Rate limiting.** A `429` from the provider opens a cooldown gate for that provider
account — 30 s base, doubling per strike, capped at 300 s. The gate is per account, so
a 429 on one key never blocks traffic routed through another. The request that hit the
limit returns `429` with `Retry-After`.

---

## 8. Caching, concurrency, transport

| Cache | TTL | Holds |
|---|---|---|
| token cache | 60 s | finished solve results, keyed by url + sitekey + type + proxy + provider + fallback flags |
| probe cache | 20 s | page probes |
| sitekey cache | 600 s | detected sitekey + slim report per url + UA |

`no_cache: true` skips the token cache. The probe and sitekey caches are internal and
always warm — a second solve of the same page skips detection entirely.

The token cache key includes the provider and both fallback flags, so switching
provider or disabling fallback is never served a stale answer from another
configuration.

Concurrency: `/solve` is synchronous and thread-safe. `/solve/bulk` runs a thread pool
of up to 64 workers. The provider clients are pooled per `(provider, key, timeout)`, so
the HTTP session, the TLS context and the cooldown gate are built once instead of per
request.

---

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `400 no captcha key found` | key is built client-side | install Playwright, or pass `sitekey` explicitly |
| `502 page fetch failed` | target unreachable, TLS error, timeout | check the URL; try `render: false` |
| `429` from the service | provider is rate limiting | wait for `retry_after_s`; add a second provider key |
| `Invalid reCAPTCHA sitekey` in `attempts` | wrong variant rung | leave `variant_fallback` on, or set `type` explicitly |
| token returned but the site rejects it | wrong UA or wrong field name | set `user_agent` to the browser UA, and use `response_field` from the response |
| `render_available: false` | Playwright missing | `pip install playwright && playwright install chromium` |
| every provider fails with an auth error | key file empty or commented | first non-`#` line, or set the env var |

---

## 10. Known limits

- Tokens are single-use and short-lived; the service hands them over, it does not
  replay them.
- A solve costs provider credit. Detection (`/detect`, `/keys`) costs nothing.
- `jobs > 1` only applies to Nopecha.
- The render pass needs a Chromium install; without it, client-side-only widgets are
  invisible to the service.
- The token cache is 60 s. Two solves of the same target inside that window return
  the same token — use `no_cache: true` if the site rejects a replay.

---

## 11. Quick start

```bash
# 1. install
pip install -r requirements.txt

# 2. key — NopechaApiKey.txt next to the script, or NOPECHA_KEY in the env
echo "your-key" > NopechaApiKey.txt

# 3. run
python captcha_solver.py

# 4. detect first — no credit spent
curl -s "http://127.0.0.1:8080/detect?url=https://example.com/checkout" | jq

# 5. solve
curl -s -X POST http://127.0.0.1:8080/solve \
  -H 'content-type: application/json' \
  -d '{"url": "https://example.com/checkout"}' | jq '.token'

# 6. or post the token straight back to the site
curl -s -X POST http://127.0.0.1:8080/solve \
  -H 'content-type: application/json' \
  -d '{"url": "https://example.com/checkout", "submit": true}' | jq '.submit'
```

---

## 12. Practical walkthrough

### 12.1 The contract

The service is HTTP only. There is no CLI and no argparse. Every parameter travels as
a JSON field or a query-string parameter.

| Need | Endpoint |
|---|---|
| See what captcha is on a page | `GET /detect?url=` |
| List every key on a page, ranked | `GET /keys?url=&type=` |
| Get a token | `POST /solve` |
| Many targets at once | `POST /solve/bulk` |
| Watch a solve as it runs | `POST /solve/stream` |
| Check a token against the vendor | `POST /verify` |
| Check a proxy | `GET /proxy?proxy=` |

`/detect` and `/keys` cost nothing. Only `/solve` and `/solve/bulk` spend provider
credit.

### 12.2 Common recipes

```bash
# detect first, spend nothing
curl -s "http://127.0.0.1:8080/detect?url=https://example.com/checkout" | jq '.type, .sitekey'

# solve with an explicit type
curl -s -X POST http://127.0.0.1:8080/solve \
  -H 'content-type: application/json' \
  -d '{"url": "https://example.com/checkout", "type": "turnstile"}' | jq

# post the token straight back to the form
curl -s -X POST http://127.0.0.1:8080/solve \
  -H 'content-type: application/json' \
  -d '{"url": "https://example.com/checkout", "submit": true, "submit_url": "https://example.com/checkout"}' | jq '.submit'
```

With `type` left at `auto`, the service infers the family from the page markup and the
shape of the key. When a page carries more than one widget, pass `type` explicitly so
the ranking picks the right one.

### 12.3 When it is slow

Check in this order:

1. `GET /metrics` — read the latency windows and find the stage that eats the seconds.
2. Read `timings` in the solve response: `probe_ms` (page fetch), `submit_ms` (job
   submission to the provider), `wait_ms` (provider solving), `total_ms`.
3. Large `probe_ms` → the target is slow or blocking; try `render: false`.
4. Large `wait_ms` → the provider is slow. Use `provider: "2captcha"` or `dev-mero`
   for failover.
5. `sitekey_cache` and `probe_cache` are internal — a second solve of the same URL
   skips detection entirely.

### 12.4 When the site rejects the token

- Match `user_agent` to the browser UA the site expects.
- Use the `response_field` from the response instead of guessing the field name.
- For Turnstile, check `turnstile_cdata` and `turnstile_chl_page_data` in `/detect` —
  if they are present, pass them through as `s_data` / `rqdata`.
- If the token was replayed inside 60 seconds, that is the cache. Use `no_cache: true`.

### 12.5 When the provider says invalid sitekey

`attempts` in the response lists every rung that was tried:

```json
"attempts": [
  {"provider": "nopecha", "sitekey": "6Lc...", "variant": "recaptcha3", "ok": false, "error": "SitekeyRejected: Invalid reCAPTCHA sitekey", "fallback": "variant"},
  {"provider": "nopecha", "sitekey": "6Lc...", "variant": "recaptcha", "ok": true, "fallback": true}
]
```

The first rung failed, the second — the sibling endpoint — produced the token.
`fallback_used: true` in the response marks it.

### 12.6 When a provider rate limits you

The `429` response carries `retry_after_s` and a `Retry-After` header. The cooldown
gate is per provider account: 30 seconds, doubling per strike, capped at 300 seconds.
Add a second provider key (`TwoCaptchaApiKey.txt`) so the failover path exists.

### 12.7 When you have many targets

```bash
# target.txt: one target per line, bare hosts are accepted
curl -s -X POST http://127.0.0.1:8080/solve/bulk \
  -H 'content-type: application/json' \
  -d '{"file": "target.txt", "concurrency": 8}' | jq '.total, .failed'
```

`ok` in the bulk response is `true` only when every target succeeded. Inspect the
`results` array for the failures.

### 12.8 Rarely needed parameters, still worth knowing

| Field | What it does |
|---|---|
| `sitekey` | skip detection and use this key directly |
| `provider` | pin one provider, disable failover |
| `variant_fallback` | `false` to make a wrong variant a hard failure |
| `max_attempts` | how many ranked keys to try per rung |
| `jobs` | send parallel provider jobs, take the first one that finishes |
| `proxy` + `proxy_type` | route the provider call through a proxy |
| `secret` | enable the built-in siteverify, get a `score` for v3 |
| `no_cache` | bypass the 60 s token cache |

### 12.9 Limits worth knowing

- Tokens are single-use and short-lived.
- A solve spends provider credit.
- `jobs > 1` applies to Nopecha only.
- The render pass needs Playwright plus Chromium.
- The token cache lives 60 seconds, so two solves of the same target inside that
  window return the same token.
