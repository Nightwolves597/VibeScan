# M5 Network Module Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A `network` scan kind that, behind an ownership attestation and the shared outbound policy, connects to a curated 57-port list on one owned host (or this computer's listeners), reads banners, sends fixed identification requests, loads well-known pages, assesses TLS and optionally probes login throttling — read-only, capped, logged connection by connection — and lands the results as findings plus a Targets & ports table.

**Architecture:** Everything lives in `backend/app/network/**` and `backend/app/api/network.py`. `plugin.register()` calls the foundation's `register_scan_kind("network", validate_payload=gate.validate_payload, start_job=job.run_network_scan, …)`. `validate_payload` checks the switch, the attestation, the host syntax, `netpolicy.check_target` by name and by every resolved address, the public allow-list and duplicates, and returns a `ScanPlan`. The async `network_scan` job opens one `netpolicy.egress_session`, wraps it in M5's `NetTransport` (the only socket opener; one egress row per connection), runs the `net_*` phases, maps observations to `FindingDraft`s, writes them with `persist_subject_drafts`, carries triage forward from the previous network scan of the same `target_key`, and finishes through `ScanEvents.done`. The frontend fills the foundation's `kScanKinds['network']` slot with a form, step list, Targets & ports section, settings card and copy.

**Tech Stack:** Python 3.13, asyncio streams + `ssl` (OpenSSL 3 from uv's standalone CPython), `h11`, `cryptography`, `psutil`, FastAPI, SQLAlchemy 2.1, pytest + pytest-asyncio (`asyncio_mode = "auto"`), ruff; Flutter 3.47.7 / Dart 3.13.5 (Riverpod 3, go_router), CI only. No new packages on either side.

**Spec:** `docs/superpowers/specs/2026-11-04-vibescan-m5-network-module-design.md`. **Binding, wins over the spec:** `docs/superpowers/plans/2026-11-04-00-m3-m5-m6-contract.md` (R50–R89; R1–R49 of the earlier contracts still bind). **Consumed, never re-implemented** (`docs/superpowers/plans/2026-11-04-01-m3-m5-m6-foundation.md`, FN2-01..06): `jobs/kinds.py` (`register_scan_kind`, `CreateContext`, `ScanPlan`, `AttestationRecord`, `scan_kind`), `hooks.register_job_kind(owns_scan=…)`, `runner.CHECK_AGAIN_HINT`, `events.EgressRow` / `ScanEvents.egress`, `attest.check_attestation` / `ATTESTATION_TEXTS`, `netpolicy` (`check_target`, `scope_of`, `REFUSAL_COPY`, `network_switch`, `NETWORK_CAPS`, `NetworkCaps`, `egress_session`, `EgressDenied`, `kill_all`, `live_sessions`, `egress_row`), `findings/store.persist_subject_drafts`, `coverage.NETWORK_REASON_CODES`, `Settings.network_off` / `network_test_slots`, stored `network_enabled` / `network_allowlist`, `tests/conftest.py` `no_real_network` / `reset_netpolicy` / `RealNetworkBlocked`, `tests/seed.seed_scan(kind=, target=)`; Dart `kScanKinds`, `ScanKindUi`, `KindStep`, `AttestationPanel`, `AttestationValue`, `NonCodeScanView`, `EgressTail`, `NonCodeResultsShell`, `findingLocation`, `ApiClient.createKindScan` / `attestationText` / `requestJson`, `NetworkSettingsCard({enabled, busy, onChanged})`. History: `docs/superpowers/plans/REVIEW-NOTES.md`, `docs/superpowers/BACKLOG.md`.

## Global Constraints

- **Lane.** `feat/m5-lane` branches from `plan/m3-m5-m6` after FN2-06. Task branches `feat/m5-lane-<task id>` (e.g. `feat/m5-lane-M5-B03`). Before any `git push` or `gh` call, `git remote get-url origin` must print `https://github.com/muhammadumer-waheed/vibescan.git`.
- **Ownership (contract).** M5 edits only: `backend/app/network/**` (incl. `api_models.py`, `transport.py`, `carry.py`, `plugin.py`, `remediation/*.md`), `backend/app/api/network.py`, the `--network` block of `scripts/smoke_test.py`, `backend/tests/fakes/netbox.py`, `backend/tests/fakes/tls_certs.py`, `backend/tests/network_helpers.py`, `backend/tests/unit/network/**`, `backend/tests/integration/test_network_*.py`, `frontend/lib/features/network/**` (replacing the foundation stubs `network_kind.dart`, `network_settings_card.dart`), `frontend/test/features/network/**`. **Never:** `jobs/pipeline.py`, `app/findings/**` (call only), `netpolicy.py` / `netpolicy_data/**` / `attest.py` / `jobs/kinds.py` / `jobs/hooks.py` / `jobs/events.py` (consume only), `app/email/**`, `api/schemas.py`, `api/serializers.py`, `api/scans.py`, `db/**`, `SCHEMA_VERSION`, `config.py`, `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `settings_page.dart`, `features/scan_kinds/**`, `core/**`, `backend/static/web/**`.
- **Backend gates** (every backend task, all clean): `cd backend && uv run ruff format . && uv run pytest -q && uv run ruff check . && uv run ruff check ../scripts && uv run ruff format --check .`. Ruff `line-length = 100`, rules `E F I B UP`, `tests/**` exempt from E501 only.
- **No real network in any test** (R88): every fake listens on `127.0.0.1` with `port=0`; names resolve only through `transport.RESOLVER` (a table in tests); the foundation's `no_real_network` guard plus the shared transport guard in `tests/netguard.py` (pre-lane, R100; it also covers Windows, where the Proactor loop connects through `ConnectEx` and bypasses `socket.socket.connect`), which M5-B03 consumes and never redefines.
- **Probe values (spec §3.3/§6, contract caps, exact):** 57 plan ports (M5-B02 table); never-send ports `9100 515 631 5678 502 102 47808 20000` (connect only, nothing read or written); ≤ 20 custom ports, 1..65535, unique; concurrency 8 (loopback, private) / 4 (public); spacing 0 / 10 ms / 50 ms; connect timeout 1.5 s / 1.5 s / 2.0 s; a loopback connect timeout counts as `closed`, elsewhere `filtered`; 3 consecutive unreachable errors → target unreachable; banner read ≤ 1 KiB or 2 s; HTTP headers ≤ 16 KiB in 5 s, body ≤ 64 KiB in 5 s; TLS handshake 5 s, ≤ 8 per port; DNS 5 s; caps `max_connections` 400/400/250, `max_http` 150/150/100, `max_http_in_flight` 2/2/1, `max_tls` 32/32/24, `wall_s` 180. All read from `netpolicy.NETWORK_CAPS[scope]`; tests lower them by monkeypatching that dict, never by literals in app code.
- **Read-only by construction:** methods `GET`/`HEAD` only; no query string, cookie, `Authorization`, `Accept-Encoding` or body; redirects never followed; `User-Agent: VibeScan/<version> (owner-attested read-only check)` (version from `importlib.metadata.version("vibescan-backend")`, `"dev"` when absent); SMTP `EHLO vibescan.invalid`; never `AUTH`, `USER`, `PASS`, `LOGIN`, Redis `INFO`/`CONFIG`/`KEYS`, Memcached `stats`/`get`, ES `_search`, Docker `containers/json`, GraphQL queries, WebSocket upgrades. Bodies are fingerprinted in memory and discarded; `.env` keeps key **names** matching `*_SECRET|*_KEY|*_TOKEN|*PASSWORD*|DATABASE_URL`, never values.
- **Egress (R72, R73):** sockets are opened only by `app/network/transport.py`; one `egress` event per connection or DNS lookup (an HTTP request's row replaces its connection's row), batched one transaction per 0.5 s; `egress_session`/`kill_all`/`egress_row` imported only under `app/network/**` and `app/api/network.py`.
- **API:** additive; request models in `app/network/api_models.py` (R61); errors use `ApiError` and the `{error:{code,message,hint}}` envelope; copy exact as M5-B05 / M5-B13 give it. Non-code scans: no project, no upload, no AI (R64, R85).
- **Windows:** each task's "Windows" line names the socket/`ssl` difference its tests tolerate; nothing is proven on Windows until M5-F06's full dispatch run.
- **Frontend:** Flutter runs **only in GitHub CI**. Each frontend task writes tests and code together and pushes `feat/m5-lane-<id>` at most **3** times (task branches run format, analyze and test only; the lane branch `feat/m5-lane` builds the web bundle). Never commit `backend/static/web/**` (R37); no new packages; requests only through `ApiClient`; every server or discovered string through `escapeControlChars`; discovered URLs are copyable text, never links, never `url_launcher`.
- **CI budget (R84):** 2,000 billable minutes a month for the repository, Windows at 2×; a full six-job run ≈ 28 billable minutes, a frontend-only run ≈ 5, a backend-only task push ≈ 1. **M5 cap: 350.** Planned spend: ≤ 15 frontend runs (≈ 75), lane pushes (≈ 15), one mid-lane `scope: backend` dispatch after M5-B12 (≈ 20, R92), ≤ 2 full runs in M5-F06 (≈ 56) — ≈ 166 of 350. Backend tasks rely on local gates and never dispatch the backend matrix. At 80 % of the cap (280) stop pushing task branches and report to the controller.
- **Commits:** the plan gives the subject only; the implementer adds the trailers. Conventional prefixes, small and frequent.

## Plan decisions (where the spec is overruled by the contract or silent; overrule here)

1. **Body (R56, R60, R61, R64).** `{"kind": "network", "target": {"mode": "this_machine"} | {"mode": "host", "host": str}, "attestation": {"owned", "text_version", "retyped", "confirmed_public"}, "probes": {...}, "custom_ports": [...]}`. The spec's `attest`, `attest_wording`, `public_confirmed`, `target.retyped` and `project_id` do not exist; a body carrying them gets `422 validation_error` (`extra="forbid"`).
2. **Check order** (spec §10.1 with R56): runner (endpoint) → `network_switch` (403 `network_disabled`) → `check_attestation` (422 `attestation_required`, 409 `attestation_outdated`) → model (422 `validation_error`) → `parse_host` (422 `invalid_target`) → retype (422 `target_mismatch`) → `check_target` by name → resolve (422 `target_unresolved`) → `check_target` per address → public: allow-list (403 `public_not_allowed`) then `confirmed_public` (409 `public_confirmation_required`) → duplicate (409 `conflict`).
3. **No project (R64).** Carry-forward finds the previous `done` scan with `kind = 'network'` and `json_extract(target_json, '$.target_key')` equal; spec §10.3 is not built.
4. **Subject findings (R67).** Subject `f"{target_key}:{port}{path}"` (`path` `""` when none; consolidated rows append `f"#{discriminator}"`), capped at 300 chars (R94): a longer one becomes its first 283 chars + `"#"` + the first 16 hex of its sha1 (`mapper.subject_for`); no `persist.py`, no `net1:` fingerprint. `finding_ids` per port are computed live by `GET /api/scans/{id}/network` from `evidence.ip` + `evidence.port`; `network_json` stores no fingerprints.
5. **Test slots.** When `Settings.network_test_slots` is set and the scope is `loopback`, the plan contains **only** the slotted plan ports (each mapped to its real port) plus custom ports. Real local services on the CI box or the dev Mac are then never touched, and Windows' slow closed-loopback connects stay out of the suite. Ignored for any other scope.
6. **This computer** probes the listener ports psutil/netstat report (plan ports first, then the rest by number, at most 60; the rest summarised), each on `127.0.0.1` for loopback binds and on the first LAN address (else `127.0.0.1`) for exposed binds. With no listener source at all it falls back to the 57-port plan on `127.0.0.1`.
7. **Caps accounting.** `connections` counts every connect attempt (HTTP included); `tls` counts only `tls_check` handshakes (HTTPS requests and TLS banners do not); `http` counts requests. Totals invariant: `egress.rows == egress.connections + egress.dns_lookups`.
8. **Rate limit.** `429`, or `503` with `Retry-After`, ends the probe as `limited`; other `5xx`, slowness, a connection error or cancel end it as `stopped`. `first_429_at` counts probe requests only (the earlier `/login` load of the HTTP phase is not counted).
9. **Severity variants** (spec §8.2 notes, decided): `db_port_exposed` fires only when no `datastore_no_auth`, `container_api_exposed`, `remote_debugger_exposed` or `admin_console_exposed` fired on that port; `admin_console_exposed` "without login" = 200 and no password field; `debug_endpoint_exposed` env/heapdump raise private/public to `critical`, loopback stays `info`; `tls_cert_expiring` < 14 days raises private/public to at least `medium`; `listener_all_interfaces` only for exposed listeners no other rule fired on.
10. **TLS grade.** Spec §7.4 plus: TLS 1.3 not offered → at most `B`. Handshake 1 uses `set_ciphers("DEFAULT:@SECLEVEL=0")` so weak servers (RSA-1024) can be observed; handshake 2 (trust) uses the default security level. `trusted` = handshake 2 succeeded, or failed only with verify code 9, 10, 62 or 64 (time or name errors, not chain errors).
11. **Shutdown copy.** A job interrupted by `SHUTDOWN` ends `failed` with `NET_INTERRUPTED_TEXT = "The server stopped while this check was running. Start the check again."` (the code pipeline's `INTERRUPTED_TEXT` asks to upload a project). `mark_interrupted` after a restart keeps the foundation's text.
12. **Health block (R95).** `/api/health` gains no `network` block; `GET /api/network/policy` is the canonical source of `enabled`, `hard_off` and `local_tls`.
13. **Allow-list** accepts only names whose `check_target` is `name_ok` or `public` (no resolution at add time); loopback/private literals → `422 invalid_target` "Only internet addresses need to be on this list" / "This computer and your local network are allowed without it".
14. **`public_target`** = `target_json` minus `ips`, `probes`, `custom_ports`, `resolved_at`, plus `rate_limit: bool` (the waiting screen needs it for its step list).
15. **Waiting screen.** `NonCodeScanView` has no slot for the spec's "84 connections · limit 400" line; each phase's closing plain event ends with `" · {n} connections · limit {cap}"`, which the view shows as its last plain message (contract conflict 1).
16. **Issues column.** `NonCodeResultsShell` has no port filter hook; tapping a port's Issues count expands the row, which says "<n> issues on this port — see the list below" (contract conflict 2).

## Review Focus

1. **A name that resolves to both IPv6 and IPv4** (`dual.test` → `::1`, `127.0.0.1`) → pinned to the first IPv4, every connection goes to it and none to `::1`; a name whose second address is link-local is refused (M5-B05 `test_dual_stack_name_pins_the_first_ipv4_and_never_touches_the_other`, `test_one_bad_address_refuses_the_name`).
2. **A host that accepts TCP but never sends a banner** on a speaks-first port → the services phase gives up after 2 s, the port stays `open` with no product, no finding is invented and the connection is closed (M5-B07 `test_silent_speaks_first_port_times_out_and_closes`).
3. **A TLS endpoint that requires SNI** → a hostname target gets a full assessment; an IP target gets grade `?` and no TLS or plaintext finding for that port (M5-B09 `test_sni_required_endpoint`).
4. **Cancel mid-scan** while connections hang → the job ends `cancelled` and every fake sees its sockets closed within 2 s, findings none (M5-B12 `test_cancel_mid_services_closes_every_socket_within_two_seconds`).
5. **A 429 on request 1 of the rate-limit probe** → `limited` after exactly one request, no pause, `rate_limit_present` (M5-B10 `test_429_on_the_first_request_stops_at_once`).

## File structure

```
backend/app/network/__init__.py      docstring only (importing registers nothing)
backend/app/network/ports.py         PortSpec, PORT_PLAN (57), NEVER_SEND_PORTS, FAMILIES, plan_ports
backend/app/network/observations.py  NetScanPlan, PlannedPort, Probes, PortObs, HttpObs, HttpPath, TlsObs,
                                     CertFacts, TargetObs, Listener, RateLimitObs, ScanObs, PhaseResult
backend/app/network/api_models.py    NetworkScanCreateIn and members, AllowlistIn
backend/app/network/gate.py          parse_host, validate_payload, allow-list helpers, error copy
backend/app/network/local.py         LocalView, local_view, netstat parser, own labels, self summary
backend/app/network/plan.py          parse_slots, build_plan
backend/app/network/transport.py     NetTransport, Stream, EgressLedger, open_transport, RESOLVER seam
backend/app/network/tcp_scan.py      net_ports phase
backend/app/network/banners.py       passive banner parsers
backend/app/network/conversations.py identification requests, run_services (net_services phase)
backend/app/network/http_probe.py    h11 client, HttpResponse
backend/app/network/consoles.py      path tiers, fingerprints, SPA canary, run_http (net_http phase)
backend/app/network/tls_check.py     local capability, handshakes, cert facts, grade, run_tls
backend/app/network/ratelimit.py     candidate, probe, run_ratelimit
backend/app/network/rules.py         RULES (40), TITLES, rule_id
backend/app/network/mapper.py        observations -> FindingDraft, remediation rendering
backend/app/network/remediation/<name>.md   one per rule (why paragraph, then fix)
backend/app/network/summary.py       coverage, counts, network_json, result_shape, public_target
backend/app/network/carry.py         carry-forward by target_key
backend/app/network/job.py           run_network_scan
backend/app/network/plugin.py        register()
backend/app/api/network.py           policy, self, allow-list, /scans/{id}/network, /scans/{id}/egress
backend/tests/fakes/netbox.py        NetBox, fake services, VulnerableBox, CLI
backend/tests/fakes/tls_certs.py     TestPki, make_pki, server_context
backend/tests/network_helpers.py     make_plan, transport_for, job_context, resolver table
backend/tests/netguard.py            (pre-lane, R100; consumed) the shared loopback-only transport guard
frontend/lib/features/network/       network_models, network_api, network_copy, network_providers,
                                     tls_grade_chip, targets_ports_section, network_scan_form,
                                     network_settings_card (replaces stub), network_kind (replaces stub)
```

---

### Task M5-B01: Fake network services and test PKI (first; used by every later test)

**Files:**
- Create: `backend/tests/fakes/netbox.py`, `backend/tests/fakes/tls_certs.py`, `backend/tests/unit/network/__init__.py` (`"""Network module unit tests."""`), `backend/tests/unit/network/conftest.py`
- Test: `backend/tests/unit/network/test_netbox.py`

**Interfaces:**
- Consumes: `cryptography` (FN2-05 dependency), stdlib `asyncio`, `ssl`, `socket`, `threading`.
- Produces (`tests/fakes/tls_certs.py`): `CertPair(cert_pem: bytes, key_pem: bytes, der: bytes)`; `TestPki(ca_pem, valid, self_signed, expired_self_signed, expiring_7d, wrong_host, rsa1024, sha1: CertPair | None)`; `make_pki(now: datetime | None = None) -> TestPki` (CA "VibeScan Test CA"; RSA-2048 keys except `rsa1024`; SAN `DNS:localhost, IP:127.0.0.1` except `wrong_host` = `DNS:other.test`; `valid` 1 → +90 days CA-signed, `expiring_7d` +7 days CA-signed, `expired_self_signed` −60 → −1 days, `self_signed` +90 days, `sha1` CA-signed SHA-1 or `None` when the library refuses); `server_context(pair, *, min_version=ssl.TLSVersion.TLSv1_2, max_version=None, ciphers="ECDHE+AESGCM:ECDHE+CHACHA20", require_sni=False) -> ssl.SSLContext` (writes the PEMs to a `tempfile` dir because `load_cert_chain` needs paths; appends `:@SECLEVEL=0` to `ciphers`; `require_sni` sets an `sni_callback` that returns `ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME` when the name is `None`).
- Produces (`tests/fakes/netbox.py`, stdlib + the module above):
  - `FakeService` — `.name`, `.port` (real, after start), `.plan_port`, `.received_all: bytes`, `.open_now: int`, `.peak_concurrent: int`, `.conns: list[Conn]` (`Conn(opened_at: float, closed_at: float | None, received: bytes)`), `.violations: list[str]`, HTTP ones also `.requests: list[tuple[str, str]]` (method, target) and `.seen_headers: list[dict[str, str]]` (lower-cased names), TLS ones `.server_names: list[str | None]`.
  - `NetBox()` — context manager running one asyncio loop in a daemon thread; `add(service, *, plan_port: int, tls: ssl.SSLContext | None = None) -> FakeService`; `stop(service) -> None` (closes the listener and its connections); `closed_port() -> int` (bind `127.0.0.1:0`, read the port, close); `close_slot(plan_port) -> int` (maps a plan port to a `closed_port()`); `slots() -> dict[int, int]` (plan → real, in `add` order); `slots_env() -> str` (`"22=50001,6379=50002"`); `services() -> list[FakeService]`; `service(plan_port: int) -> FakeService`; exit stops every service and closes every client socket within 1 s.
  - Factories (exact wire behaviour; any byte outside it appends to `violations`): `ssh()` sends `SSH-2.0-OpenSSH_9.6\r\n`; `ftp()` `220 fake ftpd ready\r\n`, `FEAT\r\n` → `211-Features:\r\n PASV\r\n UTF8\r\n211 End\r\n`, `QUIT\r\n` → `221 Bye\r\n` and close; `smtp()` `220 fake.smtp ESMTP\r\n`, `EHLO vibescan.invalid\r\n` → `250-fake.smtp\r\n250-AUTH PLAIN LOGIN\r\n250 SIZE 1000000\r\n`, `QUIT\r\n` → `221 2.0.0 Bye\r\n`; `pop3()` `+OK fake\r\n`, `CAPA\r\n` → `+OK\r\nUSER\r\n.\r\n`, `QUIT\r\n` → `+OK bye\r\n`; `imap()` `* OK fake\r\n`, `a1 CAPABILITY\r\n` → `* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\na1 OK\r\n`, `a2 LOGOUT\r\n` → `* BYE\r\na2 OK\r\n`; `telnet()` sends `b"\xff\xfd\x01login: "` (any byte received is a violation); `vnc()` sends `RFB 003.008\n`; `mysql(ssl=False)` sends a protocol-10 greeting with server version `8.0.36` and capability flags without `CLIENT_SSL` (0x0800) (with it when `ssl=True`); `redis(auth=False)` `PING\r\n` → `+PONG\r\n` (auth: `-NOAUTH Authentication required.\r\n`); `memcached()` `version\r\n` → `VERSION 1.6.21\r\n`; `postgres()` the 8 bytes `00 00 00 08 04 d2 16 2f` → `N`; `silent(hold_s: float | None = None)` accepts and never sends (closes after `hold_s` when given).
  - HTTP factories (a minimal HTTP/1.1 parser in the fake; one request per connection; a method other than GET/HEAD, a `?` in the target or a request body is a violation): `http_app()` — `/` 200 `<html><title>Shop login</title><form><input name=user><input type=password name=pw></form></html>` with `Server: fakehttpd/2.4.1` and `X-Powered-By: Express`; `/.env` 200 `text/plain` `APP_NAME=shop\nJWT_SECRET=fake-jwt-secret-value\nDATABASE_URL=postgres://u:fake-db-password@db/x\n`; `/.git/HEAD` `ref: refs/heads/main\n`; `/actuator/env` `{"activeProfiles":[],"propertySources":[]}`; `/phpmyadmin/` `<title>phpMyAdmin</title>` with a password field; `/docs` `<title>Swagger UI</title><div id="swagger-ui"></div>`; `/openapi.json` `{"openapi":"3.1.0","info":{}}`; `/graphql` `<title>GraphQL Playground</title>`; `/metrics` `# HELP up 1\n# TYPE up gauge\nup 1\n`; `/login` 200 page with a password field; anything else 404 `Not Found`. `http_spa()` — every path 200 `<html><title>App</title><div id=root></div></html>`. `http_limited(limit=5)` — `/login` 200 for the first `limit` requests, then `429` with `Retry-After: 30`; other paths 404. `http_flaky(fail_at=3)` — `/login` 500 from request `fail_at` on. `http_slow_login(slow_from=4, delay_s=0.4)` — `/login` 200, delayed from request `slow_from` on. `http_rate_headers()` — `/login` 200 with `RateLimit-Limit: 100` and `RateLimit-Remaining: 99`. `http_big()` — `/` 200 with a 10 MiB body and a correct `Content-Length`. `http_redirect()` — `/` 302 `Location: https://elsewhere.test/login`, `/admin` 302 `Location: /login`. `docker()` — `/_ping` `OK`, `/version` `{"Version":"24.0.7","ApiVersion":"1.43"}`. `http_routes(routes: dict[str, tuple[int, dict[str, str], bytes]])` — generic, 404 otherwise. `tls_http(pair, **server_context_kwargs)` — HTTPS on `server_context(...)`, `/` 200 `<title>hello</title>`, 404 otherwise.
  - `VulnerableBox()` — a `NetBox` pre-filled with plan ports `22 ssh`, `21 ftp`, `25 smtp`, `23 telnet`, `6379 redis`, `11211 memcached`, `5432 postgres`, `2375 docker`, `8080 http_app`, `80 http_limited(limit=5)`, `443 tls_http(pki.expired_self_signed)`, and `close_slot(3306)`, `close_slot(27017)`; `.closed_plan_ports == (3306, 27017)`; `main(argv=None) -> int` (`python -m tests.fakes.netbox --serve` prints the slot map and serves until Ctrl+C, binding `127.0.0.1` only).
- Produces (`tests/unit/network/conftest.py`): fixtures `pki` (session scope, `make_pki()`), `netbox` (function scope, a started `NetBox`).

- [ ] **Step 1: Write the failing tests** (`tests/unit/network/test_netbox.py`)

```python
import socket
import ssl
import time
from datetime import UTC, datetime

import pytest
from cryptography import x509

from tests.fakes.netbox import NetBox, VulnerableBox, http_app, http_limited, redis, silent, ssh, tls_http


def talk(port, data=b"", timeout=2.0):
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        if data:
            s.sendall(data)
        try:
            return s.recv(1024)
        except TimeoutError:
            return b""


def get(port, path, method="GET"):
    with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
        s.sendall(f"{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        out = b""
        while chunk := s.recv(65536):
            out += chunk
    return out


def status(raw):
    return int(raw.split(b"\r\n", 1)[0].split()[1])


def test_banners_replies_and_what_the_fake_received(netbox):
    sh = netbox.add(ssh(), plan_port=22)
    r = netbox.add(redis(), plan_port=6379)
    assert talk(sh.port).startswith(b"SSH-2.0-OpenSSH_9.6\r\n")
    assert talk(r.port, b"PING\r\n") == b"+PONG\r\n"
    assert r.received_all == b"PING\r\n" and r.violations == []
    assert netbox.slots() == {22: sh.port, 6379: r.port}
    assert netbox.slots_env() == f"22={sh.port},6379={r.port}"


def test_http_app_routes_requests_and_violations(netbox):
    app = netbox.add(http_app(), plan_port=8080)
    env = get(app.port, "/.env")
    assert status(env) == 200 and b"JWT_SECRET=fake-jwt-secret-value" in env
    assert status(get(app.port, "/nope")) == 404
    assert app.requests == [("GET", "/.env"), ("GET", "/nope")] and app.violations == []
    get(app.port, "/x?q=1", method="POST")
    assert app.violations == ["POST /x?q=1"]


def test_http_limited_answers_429_after_the_limit(netbox):
    lim = netbox.add(http_limited(limit=5), plan_port=80)
    codes = [status(get(lim.port, "/login")) for _ in range(6)]
    assert codes == [200, 200, 200, 200, 200, 429]
    assert b"Retry-After: 30" in get(lim.port, "/login")


def test_silent_never_speaks_and_open_connections_are_counted(netbox):
    s = netbox.add(silent(), plan_port=22)
    conn = socket.create_connection(("127.0.0.1", s.port), timeout=2)
    conn.settimeout(0.3)
    with pytest.raises(TimeoutError):
        conn.recv(1)
    assert s.open_now == 1
    conn.close()
    time.sleep(0.2)
    assert (s.open_now, s.peak_concurrent) == (0, 1)


def test_a_closed_slot_refuses(netbox):
    port = netbox.close_slot(3306)
    with pytest.raises(OSError):  # refused; on Windows loopback possibly after ~1 s of SYN retries
        socket.create_connection(("127.0.0.1", port), timeout=2.5)
    assert netbox.slots()[3306] == port


def test_pki_properties(pki):
    now = datetime.now(UTC)
    exp = x509.load_pem_x509_certificate(pki.expired_self_signed.cert_pem)
    assert exp.not_valid_after_utc < now and exp.issuer == exp.subject
    soon = x509.load_pem_x509_certificate(pki.expiring_7d.cert_pem)
    assert 6 <= (soon.not_valid_after_utc - now).days <= 7
    assert x509.load_pem_x509_certificate(pki.rsa1024.cert_pem).public_key().key_size == 1024
    san = x509.load_pem_x509_certificate(pki.wrong_host.cert_pem).extensions.get_extension_for_class(
        x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["other.test"]


def test_tls_http_records_sni_and_sni_required_refuses_a_nameless_hello(netbox, pki):
    t = netbox.add(tls_http(pki.valid), plan_port=443)
    need = netbox.add(tls_http(pki.valid, require_sni=True), plan_port=8443)
    ctx = ssl.create_default_context(cadata=pki.ca_pem.decode())
    with socket.create_connection(("127.0.0.1", t.port)) as raw:
        with ctx.wrap_socket(raw, server_hostname="localhost") as s:
            s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            assert b" 200 " in s.recv(1024)
    assert t.server_names == ["localhost"]
    anon = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    anon.check_hostname, anon.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection(("127.0.0.1", need.port)) as raw, pytest.raises(ssl.SSLError):
        anon.wrap_socket(raw, server_hostname=None).do_handshake()


def test_vulnerable_box_starts_every_acceptance_fake():
    with VulnerableBox() as box:
        assert set(box.slots()) == {21, 22, 23, 25, 80, 443, 2375, 3306, 5432, 6379, 8080, 11211, 27017}
        assert box.closed_plan_ports == (3306, 27017)
```

- [ ] **Step 2: Run to verify they fail**

Run: `cd backend && uv run pytest -q tests/unit/network/test_netbox.py`
Expected: FAIL — `ModuleNotFoundError: No module named 'tests.fakes.netbox'`.

- [ ] **Step 3: Implement `tls_certs.py`, `netbox.py` and the two fixtures** per Interfaces. Each service is an `asyncio.start_server(host="127.0.0.1", port=0, ssl=…)` on the box's loop; handlers count `open_now`/`peak_concurrent` in `try/finally`; `add` and `stop` hop onto the loop with `asyncio.run_coroutine_threadsafe(...).result(5)`.

Windows: the Proactor loop serves TLS and plain streams alike; `start_server` does not set `SO_REUSEADDR` there; a connect to a closed loopback port is refused only after ~1 s of SYN retries, so `close_slot` tests allow 2.5 s and accept any `OSError`.

- [ ] **Step 4: Run the tests, then the gates**

Run: `cd backend && uv run pytest -q tests/unit/network/test_netbox.py`
Expected: PASS (`test_pki_properties` may skip `sha1` only through `pki.sha1 is None`). Then the gates: all clean.

- [ ] **Step 5: Commit** — `test(network): fake TCP/TLS/HTTP services, a vulnerable box and a test PKI`

---

### Task M5-B02: Port plan, observation types, request models and host syntax

**Files:**
- Create: `backend/app/network/__init__.py` (`"""Network module (M5): attested, read-only checks of a host you own."""`), `backend/app/network/ports.py`, `backend/app/network/observations.py`, `backend/app/network/api_models.py`, `backend/app/network/gate.py` (only `parse_host` and the copy constants in this task)
- Test: `backend/tests/unit/network/test_ports.py`, `test_api_models.py`, `test_parse_host.py`

**Interfaces:**
- Consumes: `netpolicy.NetworkCaps`, `netpolicy.Scope`; `textcheck.has_forbidden_controls`; `errors.ApiError`.
- Produces (`ports.py`): `PortSpec(port: int, service: str, family: str, speaks_first: bool, tls: bool, id_probe: str | None, connect_only: bool, http: bool, custom: bool = False)` (frozen); `FAMILIES = ("remote", "files", "mail", "web", "database", "queue", "infra", "debug_ai")`; `PORT_PLAN: tuple[PortSpec, ...]` (57, spec §6.1); `NEVER_SEND_PORTS = frozenset({9100, 515, 631, 5678, 502, 102, 47808, 20000})`; `plan_ports(custom: Sequence[int], *, seed: str) -> list[PortSpec]` (families in `FAMILIES` order, each shuffled by `random.Random(f"{seed}:{family}")`, then custom ports not in the plan as `PortSpec(p, "unknown", "custom", False, False, None, p in NEVER_SEND_PORTS, False, True)`).
  - `speaks_first`: 21 22 23 25 110 143 465 587 993 995 3306 5900. `tls`: 443 465 993 995 2376 6443 8443 10250. `connect_only`: 445 1433 1521 3389 5672 5678 9092 27017. `http` (HTTP phase targets): the web family plus 5601 9001 15672. `id_probe`: 21 `ftp_feat`, 25/587 `smtp_ehlo`, 110 `pop3_capa`, 143 `imap_capability`, 5432 `pg_sslrequest`, 6379 `redis_ping`, 11211 `memcached_version`, and `http:<name>` for 1234 lmstudio, 2375 docker, 2379 etcd, 5984 couchdb, 6333 qdrant, 7474 neo4j, 8086 influxdb, 8123 clickhouse, 8200 vault, 8500 consul, 8888 jupyter, 9090 prometheus, 9200 elasticsearch, 9229 inspector, 11434 ollama, `tls_http:<name>` for 2376 docker, 6443 kube, 10250 kubelet.
- Produces (`observations.py`, dataclasses; mutable unless noted; `{}`/`[]`/`set()` defaults below mean `field(default_factory=…)`):
  - `Probes(banners: bool = True, http: bool = True, tls: bool = True, rate_limit: bool = False)` (frozen).
  - `PlannedPort(spec: PortSpec, ip: str, real_port: int, bind: Literal["exposed", "loopback"] | None = None, process: str | None = None)` (frozen).
  - `NetScanPlan(scan_id: str, mode: Literal["this_machine", "host"], target_key: str, label: str, host: str | None, scope: Scope, ips: tuple[str, ...], ports: tuple[PlannedPort, ...], probes: Probes, caps: NetworkCaps, listeners_source: str | None = None)` (frozen; `host` = the typed hostname for SNI and `Host`, `None` for IP literals and this computer).
  - `HttpPath(path, method, status: int | None, cls: str, length_bucket: str, title: str | None = None, signature: str | None = None, extra: dict = {})`; `cls ∈ exposed | absent | protected | redirect | error`.
  - `HttpObs(scheme, status: int | None, server, x_powered_by, hsts: bool, title, password_form: bool, landing: str | None, location: str | None, paths: list[HttpPath], error: str | None)`.
  - `CertFacts(subject, issuer, sans: list[str], serial, not_before, not_after, days_left: int, key: str, key_bits: int | None, sig_hash: str | None, self_signed: bool, trusted: bool | None, name_ok: bool | None)`.
  - `TlsObs(grade: str, versions: dict[str, str], negotiated: dict[str, str], weak: dict[str, str], cert: CertFacts | None, error: str | None, limited: bool)`; `versions` keys `tls1_3 tls1_2 tls1_1 tls1_0`, values `offered | not_offered | unavailable | not_tested`; `weak` keys `broken static_rsa`, same values.
  - `PortObs(port: int, real_port: int, state: str, connect_ms: int | None = None, service: str = "unknown", product: str | None = None, version: str | None = None, banner: str | None = None, facts: dict = {}, bind: str | None = None, process: str | None = None, http: HttpObs | None = None, tls: TlsObs | None = None, probed: set[str] = set(), custom: bool = False)`; `state ∈ open | closed | filtered | skipped`; `probed` holds the phase names that touched the port.
  - `Listener(ip: str, port: int, pid: int | None, process: str | None, bind: Literal["exposed", "loopback"], own: str | None = None)` (frozen).
  - `TargetObs(ip: str, label: str, ports: dict[int, PortObs], reachable: bool = True, listeners: list[Listener] = [])`.
  - `RateLimitObs(ip, port, scheme, path, outcome: str, requests: int, statuses: list[int], first_429_at: int | None, headers: list[str], stop_reason: str | None)`; `outcome ∈ limited | headers_only | not_observed | stopped`.
  - `ScanObs(targets: dict[str, TargetObs], rate_limit: RateLimitObs | None = None, local_tls: dict[str, bool] | None = None)`.
  - `PhaseResult(status: Literal["ran", "partial", "skipped"], reason: str | None = None, done: int = 0, total: int = 0)` (frozen); `Progress = Callable[[float], None]`.
- Produces (`api_models.py`, every model `ConfigDict(extra="forbid")`): `NetworkTargetThisMachine(mode: Literal["this_machine"])`; `NetworkTargetHost(mode: Literal["host"], host: StrictStr = Field(min_length=1, max_length=255))`; `NetworkProbesIn(banners: StrictBool = True, http: StrictBool = True, tls: StrictBool = True, rate_limit: StrictBool = False)`; `NetworkScanCreateIn(kind: Literal["network"], target: NetworkTargetThisMachine | NetworkTargetHost = Field(discriminator="mode"), attestation: dict[str, Any], probes: NetworkProbesIn = NetworkProbesIn(), custom_ports: list[StrictInt] = Field(default_factory=list, max_length=20))` with an `after` validator: each port 1..65535 (`"custom_ports must be between 1 and 65535"`), unique (`"custom_ports must not repeat"`); `AllowlistIn(host: StrictStr = Field(min_length=1, max_length=255), confirm: StrictBool)`.
- Produces (`gate.py`): `ParsedHost(text: str, ip: str | None)` (frozen; `text` normalised, `ip` the compressed literal or None); `parse_host(raw: str) -> ParsedHost` raising `ApiError(422, "invalid_target", INVALID_MESSAGE, hint)`; `normalise(raw: str) -> str` (strip, lower-case, one trailing dot dropped, IPv6 brackets removed); constants `INVALID_MESSAGE = "That is not a single device name or IP address"`, `HINT_URL = "Type only the device name or IP, without http:// or a path"`, `HINT_PORT = "Leave the port out; add extra ports below"`, `HINT_ONE = "VibeScan checks one device at a time"`, `HINT_SPELLING = "Check the spelling"`.
  - Rule order (first match wins): empty, > 253 chars or `has_forbidden_controls` → spelling; a CIDR (`/\d{1,3}$` after an IP-like head), a range (`^\d+(\.\d+){3}-\d+$`), `*`, `,` or whitespace → one; `://` or any of `/ ? # @` → URL; `name:digits` or `[v6]:digits` → port; a `%` → spelling; an IP literal → `ParsedHost(str(ip_address), str(ip_address))`; else IDNA (`codec "idna"`) with labels `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$` → `ParsedHost(name, None)`, any failure → spelling.

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/network/test_ports.py
from app.network.ports import FAMILIES, NEVER_SEND_PORTS, PORT_PLAN, plan_ports

EXPECTED = {
    "remote": [22, 23, 3389, 5900], "files": [21, 445], "mail": [25, 110, 143, 465, 587, 993, 995],
    "web": [80, 443, 3000, 4200, 5000, 5173, 7860, 8000, 8080, 8081, 8443, 8501, 8888, 9000],
    "database": [1433, 1521, 3306, 5432, 5984, 6333, 6379, 7474, 8086, 8123, 9200, 11211, 27017],
    "queue": [5672, 9092, 15672], "infra": [2375, 2376, 2379, 5601, 6443, 8200, 8500, 9001, 9090, 10250],
    "debug_ai": [1234, 5678, 9229, 11434],
}


def test_the_plan_is_the_57_curated_ports():
    assert len(PORT_PLAN) == 57 == len({p.port for p in PORT_PLAN})
    assert {f: sorted(p.port for p in PORT_PLAN if p.family == f) for f in FAMILIES} == EXPECTED
    assert {p.port for p in PORT_PLAN if p.tls} == {443, 465, 993, 995, 2376, 6443, 8443, 10250}
    assert {p.port for p in PORT_PLAN if p.connect_only} == {445, 1433, 1521, 3389, 5672, 5678, 9092, 27017}
    assert {p.port for p in PORT_PLAN if p.speaks_first} == {21, 22, 23, 25, 110, 143, 465, 587, 993, 995, 3306, 5900}
    assert NEVER_SEND_PORTS == {9100, 515, 631, 5678, 502, 102, 47808, 20000}


def test_plan_ports_shuffles_within_families_and_appends_custom_ports():
    a, b = plan_ports([8080, 9100, 31337], seed="s1"), plan_ports([8080, 9100, 31337], seed="s1")
    assert [p.port for p in a] == [p.port for p in b] and len(a) == 59
    assert [p.family for p in a][:4] == ["remote"] * 4
    custom = {p.port: p for p in a if p.custom}
    assert set(custom) == {9100, 31337} and custom[9100].connect_only and not custom[31337].connect_only
```

```python
# tests/unit/network/test_parse_host.py
import pytest

from app.errors import ApiError
from app.network.gate import HINT_ONE, HINT_PORT, HINT_SPELLING, HINT_URL, parse_host


@pytest.mark.parametrize(("raw", "text", "ip"), [
    ("NAS.Local.", "nas.local", None), ("192.168.1.20", "192.168.1.20", "192.168.1.20"),
    ("[::1]", "::1", "::1"), ("bücher.example", "xn--bcher-kva.example", None), ("localhost", "localhost", None),
])
def test_accepted(raw, text, ip):
    assert (parse_host(raw).text, parse_host(raw).ip) == (text, ip)


@pytest.mark.parametrize(("raw", "hint"), [
    ("http://nas.local", HINT_URL), ("nas.local/admin", HINT_URL), ("user@nas", HINT_URL),
    ("nas.local:8080", HINT_PORT), ("[::1]:8080", HINT_PORT), ("10.0.0.0/24", HINT_ONE),
    ("10.0.0.1-9", HINT_ONE), ("*", HINT_ONE), ("a.lan,b.lan", HINT_ONE), ("nas local", HINT_ONE),
    ("", HINT_SPELLING), ("a" * 254, HINT_SPELLING), ("nas‮.local", HINT_SPELLING),
    ("fe80::1%en0", HINT_SPELLING), ("-nas.local", HINT_SPELLING), ("a" * 64 + ".lan", HINT_SPELLING),
])
def test_refused_with_a_hint(raw, hint):
    with pytest.raises(ApiError) as exc:
        parse_host(raw)
    assert (exc.value.status, exc.value.code, exc.value.hint) == (422, "invalid_target", hint)
```

`test_api_models.py`: `NetworkScanCreateIn.model_validate` accepts `{"kind": "network", "target": {"mode": "host", "host": "nas.local"}, "attestation": {}}` with probe defaults `(True, True, True, False)`; raises `ValidationError` for `custom_ports` `[8080, 8080]`, `[0]`, `[65536]`, `[True]`, 21 entries, a `project_id` key, `{"mode": "this_machine", "host": "x"}` and `{"mode": "host"}`; `AllowlistIn(host="vps.example.net", confirm=True)` round-trips.

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest -q tests/unit/network/test_ports.py tests/unit/network/test_api_models.py tests/unit/network/test_parse_host.py` → FAIL (`No module named 'app.network'`).
- [ ] **Step 3: Implement** the four files per Interfaces (no I/O; `gate.py` imports nothing from `transport`).
- [ ] **Step 4: Run them and the gates** — PASS, all clean.
- [ ] **Step 5: Commit** — `feat(network): port plan, observation types, request models and host syntax`

---

### Task M5-B03: Transport — the only socket opener, egress ledger and test seams

**Files:**
- Create: `backend/app/network/transport.py`, `backend/tests/network_helpers.py`
- Modify: `backend/tests/unit/network/conftest.py` (append fixture `resolver`; the loopback transport guard comes from `tests/netguard.py`, R100)
- Test: `backend/tests/unit/network/test_transport.py`

**Interfaces:**
- Consumes: `netpolicy.egress_session`, `EgressSession` (`check`, `count`, `remaining`, `pace`, `slot`, `track`, `untrack`), `EgressDenied`, `NETWORK_CAPS`, `NetworkCaps`, `egress_row`; `events.EgressRow`; `CancelToken`; M5-B01 fakes; M5-B02 `NetScanPlan`, `PlannedPort`, `Probes`, `PORT_PLAN`.
- Produces (`transport.py`):
  - Seams (module attributes): `RESOLVER: Callable[[str], list[str]]` (default `_system_resolve`: `socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)`, unique addresses in returned order); `OPEN_CONNECTION = asyncio.open_connection`; `FLUSH_S = 0.5`.
  - `class TargetUnresolved(Exception)`.
  - `EgressTotals(rows=0, connections=0, handshakes=0, http_requests=0, dns_lookups=0, bytes_out=0, bytes_in=0, denied=0)` with `as_dict() -> dict[str, int]`.
  - `EgressLedger(sink: Callable[[Sequence[EgressRow]], int] | None, *, phase: str = "queued")` — `.phase` (set by the job per phase), `.totals`, `.records: list[EgressRow]` (every row; the API-time ledger passes `sink=None`), `add(host, port, proto, *, outcome, ms=None, detail="", level=None) -> None` (builds `netpolicy.egress_row(host, port, proto, outcome=…, phase=self.phase, ms=…, detail=…, level=…)`, buffers it, `totals.rows += 1`, `denied += 1` for `outcome == "denied"`), `async flush() -> None` (`await asyncio.to_thread(sink, batch)`), async context manager that flushes every `FLUSH_S` and once more on exit.
  - `Stream` — `.ip`, `.port`, `.tls: bool`; `async read(n: int, *, timeout: float) -> bytes` (`b""` at EOF; `TimeoutError` on timeout); `async read_upto(cap: int, *, timeout: float) -> bytes` (until `cap`, EOF or timeout, never raises on timeout); `async write(data: bytes) -> None` (write + drain); `ssl_object -> ssl.SSLObject | None`; `peer_der -> bytes | None`; byte counters fed to the ledger totals.
  - `NetTransport` — `.caps`, `.scope`, `.ledger`, `.session`; `check() -> None`; `remaining(what: str) -> int`; `connect(ip, port, *, purpose: str, proto: str = "tcp", ssl_ctx: ssl.SSLContext | None = None, server_hostname: str | None = None, timeout: float | None = None, count_tls: bool = False, log: bool = True) -> AbstractAsyncContextManager[Stream]`; `http_slot(ip: str) -> AbstractAsyncContextManager[None]` (`asyncio.Semaphore(caps.max_http_in_flight)` per IP); `async resolve(host: str, *, timeout: float = 5.0) -> list[str]` (raises `TargetUnresolved`; logs `resolve <host> → ok (<ms> ms) · <addr>, <addr>` or `→ error`, `totals.dns_lookups += 1`).
  - `connect` order: `check()`; `(ip, port)` not in the plan → ledger row `outcome="denied"`, raise `EgressDenied("not_allowed")`; `session.count("connections")` (+ `"tls"` when `count_tls`); `async with session.slot()`; `await session.pace()`; the connect runs as a task tracked through a closer that cancels it; `asyncio.wait_for(OPEN_CONNECTION(ip, port, ssl=ssl_ctx, server_hostname=…, ssl_handshake_timeout=5.0 if ssl_ctx else None), timeout or caps.connect_timeout_s)`; the writer is tracked through `_LoopCloser(writer, loop)` whose `close()` runs `loop.call_soon_threadsafe(writer.close)` off the loop thread (`kill_all` may run in a worker thread); outcomes logged: `open`, `refused`, `timeout`, `unreachable`, `tls_error`; the row is written when the stream closes (`ms` = connect time) unless `log=False` and the connect succeeded (the HTTP client then writes its own row); `totals.connections += 1` per attempt, `handshakes += 1` when `count_tls`.
  - `@asynccontextmanager async def open_transport(scan_id: str, *, scope: Scope, ports: Iterable[tuple[str, int]], cancel: CancelToken, sink=None, caps: NetworkCaps | None = None, phase: str = "queued") -> AsyncIterator[NetTransport]` — opens `egress_session("network", scan_id, cancel=cancel, limits={"connections": c.max_connections, "http": c.max_http, "tls": c.max_tls}, concurrency=c.concurrency, wall_s=c.wall_s, min_interval_s=c.min_interval_s)` with `c = caps or NETWORK_CAPS[scope]`, and the ledger; `ports` are `(ip, real_port)` pairs.
- Produces (`tests/network_helpers.py`): `make_plan(slots: Mapping[int, int], *, scope: Scope = "loopback", host: str | None = None, probes: Probes = Probes(), custom: Mapping[int, int] | None = None, caps: NetworkCaps | None = None, scan_id: str = "t1") -> NetScanPlan` (plan ports from `PORT_PLAN` for each slotted plan port, `ip="127.0.0.1"`); `transport_for(plan, *, cancel: CancelToken | None = None, sink=None) -> AbstractAsyncContextManager[NetTransport]`; `class RecordingSink` (callable; `.batches: list[list[EgressRow]]`).
- Produces (`conftest.py`): `resolver(monkeypatch) -> dict[str, list[str]]` (a mutable table installed as `transport.RESOLVER`; a missing name raises `socket.gaierror`). Consumes (pre-lane, R100): `tests/netguard.py`'s autouse guard, which wraps `transport.OPEN_CONNECTION` so any host other than `127.0.0.1` / `::1` raises `RealNetworkBlocked`; M5 keeps `OPEN_CONNECTION` as the seam it wraps and does not define a guard of its own.
- Sessions are keyed by `id(session)` (R97): no M5 code or test looks a session up by `(kind, scan_id)`; concurrent API-time sessions with `scan_id=""` coexist.

Windows: the Proactor loop connects through `ConnectEx` (the foundation's `socket.connect` guard does not see it, hence the shared `tests/netguard.py` transport guard); a refused loopback connect may surface as `TimeoutError` after the SYN retries, so tests accept `refused` or `timeout`; `writer.close()` from a non-loop thread must go through `call_soon_threadsafe`; timer resolution (~15.6 ms) makes spacing assertions use a 5 ms tolerance.

- [ ] **Step 1: Write the failing tests** (`tests/unit/network/test_transport.py`)

```python
import asyncio
import dataclasses
import re

import pytest

from app import netpolicy
from app.jobs.cancel import CancelToken
from app.netpolicy import EgressDenied, NETWORK_CAPS
from app.network.transport import TargetUnresolved, open_transport
from tests.conftest import RealNetworkBlocked
from tests.fakes.netbox import silent
from tests.network_helpers import RecordingSink


async def hold(t, port, s=0.2):
    async with t.connect("127.0.0.1", port, purpose="connect"):
        await asyncio.sleep(s)


@pytest.mark.parametrize(("scope", "peak"), [("loopback", 8), ("private", 8), ("public", 4)])
async def test_concurrency_never_exceeds_the_scope_cap(netbox, scope, peak):
    fake = netbox.add(silent(), plan_port=22)
    async with open_transport("t1", scope=scope, ports=[("127.0.0.1", fake.port)], cancel=CancelToken()) as t:
        await asyncio.gather(*(hold(t, fake.port) for _ in range(20)))
    assert fake.peak_concurrent == peak


async def test_public_connections_are_spaced_by_50_ms(netbox):
    fake = netbox.add(silent(), plan_port=22)
    async with open_transport("t1", scope="public", ports=[("127.0.0.1", fake.port)], cancel=CancelToken()) as t:
        await asyncio.gather(*(hold(t, fake.port, 0.0) for _ in range(6)))
    starts = sorted(c.opened_at for c in fake.conns)
    assert min(b - a for a, b in zip(starts, starts[1:])) >= 0.045


async def test_an_address_outside_the_plan_is_denied_logged_and_never_dialled(netbox):
    fake = netbox.add(silent(), plan_port=22)
    async with open_transport("t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=CancelToken()) as t:
        for ip, port in (("127.0.0.2", fake.port), ("127.0.0.1", fake.port + 1)):
            with pytest.raises(EgressDenied) as exc:
                async with t.connect(ip, port, purpose="connect"):
                    pass
            assert exc.value.code == "not_allowed"
    assert fake.conns == [] and t.ledger.totals.denied == 2
    assert all(r.level == "warn" and "→ denied" in r.message for r in t.ledger.records)


async def test_the_connection_cap_raises_cap_reached(netbox):
    fake = netbox.add(silent(), plan_port=22)
    caps = dataclasses.replace(NETWORK_CAPS["loopback"], max_connections=3)
    async with open_transport("t1", scope="loopback", ports=[("127.0.0.1", fake.port)],
                              cancel=CancelToken(), caps=caps) as t:
        for _ in range(3):
            await hold(t, fake.port, 0.0)
        with pytest.raises(EgressDenied) as exc:
            await hold(t, fake.port, 0.0)
    assert exc.value.code == "cap_reached" and len(fake.conns) == 3


@pytest.mark.parametrize("how", ["cancel", "kill_all"])
async def test_cancel_and_kill_close_open_streams_within_one_poll(netbox, how):
    fake = netbox.add(silent(), plan_port=22)
    token = CancelToken()
    async with open_transport("t1", scope="loopback", ports=[("127.0.0.1", fake.port)], cancel=token) as t:
        async def reader():
            async with t.connect("127.0.0.1", fake.port, purpose="banner") as st:
                return await st.read_upto(1024, timeout=10)
        tasks = [asyncio.create_task(reader()) for _ in range(3)]
        await asyncio.sleep(0.2)
        if how == "cancel":
            token.set()
        else:
            assert await asyncio.to_thread(netpolicy.kill_all, "disabled", kind="network") == 1
        await asyncio.wait_for(asyncio.gather(*tasks, return_exceptions=True), timeout=0.6)
        await asyncio.sleep(0.1)
        assert fake.open_now == 0
        with pytest.raises(EgressDenied) as exc:
            t.check()
    assert exc.value.code == ("cancelled" if how == "cancel" else "killed")


async def test_one_egress_row_per_connection_and_batched_flushes(netbox):
    fake = netbox.add(silent(), plan_port=22)
    closed = netbox.closed_port()
    sink = RecordingSink()
    ports = [("127.0.0.1", fake.port), ("127.0.0.1", closed)]
    async with open_transport("t1", scope="loopback", ports=ports, cancel=CancelToken(), sink=sink) as t:
        t.ledger.phase = "net_ports"
        await hold(t, fake.port, 0.0)
        with pytest.raises(OSError):
            await hold(t, closed, 0.0)
    rows = [r for b in sink.batches for r in b]
    assert re.fullmatch(rf"tcp 127\.0\.0\.1:{fake.port} → open \(\d+ ms\)", rows[0].message)
    assert re.fullmatch(rf"tcp 127\.0\.0\.1:{closed} → (refused|timeout)( \(\d+ ms\))?", rows[1].message)
    assert {r.phase for r in rows} == {"net_ports"} and len(sink.batches) == 1
    assert (t.ledger.totals.rows, t.ledger.totals.connections) == (2, 2)


async def test_resolve_reads_the_table_and_logs_one_row(resolver):
    resolver["nas.local"] = ["192.168.1.20"]
    async with open_transport("t1", scope="private", ports=[], cancel=CancelToken()) as t:
        assert await t.resolve("nas.local") == ["192.168.1.20"]
        with pytest.raises(TargetUnresolved):
            await t.resolve("ghost.lan")
    assert t.ledger.records[0].message.startswith("resolve nas.local → ok (")
    assert t.ledger.records[0].message.endswith(" · 192.168.1.20") and t.ledger.totals.dns_lookups == 2


async def test_the_loopback_guard_stops_a_planned_non_loopback_address():
    async with open_transport("t1", scope="private", ports=[("10.0.0.5", 22)], cancel=CancelToken()) as t:
        with pytest.raises(RealNetworkBlocked):
            async with t.connect("10.0.0.5", 22, purpose="connect"):
                pass
```

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest -q tests/unit/network/test_transport.py` → FAIL (`No module named 'app.network.transport'`).
Also in `test_transport.py`: `test_two_api_time_sessions_with_an_empty_scan_id_coexist` (two concurrent `open_transport("", scope="private", ports=[], cancel=CancelToken())` blocks; cancelling one leaves the other's `check()` passing; `len(netpolicy.live_sessions()) == 2` inside both).

- [ ] **Step 3: Implement `transport.py`, `tests/network_helpers.py` and the `resolver` fixture** per Interfaces. `connect` is an `@asynccontextmanager`; on exit it untracks and closes the writer (`await writer.wait_closed()` with `contextlib.suppress(Exception)`), then writes its ledger row.
- [ ] **Step 4: Run them and the gates** — PASS, all clean.
- [ ] **Step 5: Commit** — `feat(network): transport over the egress session with one egress row per connection`

---

### Task M5-B04: This computer — listeners, addresses and binds (no egress)

**Files:**
- Create: `backend/app/network/local.py`, `backend/tests/unit/network/fixtures/netstat_macos.txt`
- Test: `backend/tests/unit/network/test_local.py`

**Interfaces:**
- Consumes: `psutil`; `Settings.port`, `Settings.ollama_url`; M5-B02 `Listener`.
- Produces: `Interface(name: str, ip: str)` (frozen); `LocalView(lan: tuple[Interface, ...], listeners: tuple[Listener, ...], listeners_source: Literal["psutil", "netstat"] | None)` (frozen); seams `NET_CONNECTIONS = psutil.net_connections`, `NET_IF_ADDRS = psutil.net_if_addrs`, `NET_IF_STATS = psutil.net_if_stats`, `PROCESS_NAME: Callable[[int], str | None]`, `NETSTAT: Callable[[], str]` (`subprocess.run(["netstat", "-an", "-p", "tcp"], capture_output=True, text=True, timeout=10, check=False).stdout`); `VIRTUAL_ADAPTER = re.compile(r"(?i)^(vEthernet|docker|br-|veth|utun|awdl|llw|vmnet)")`; `MAX_LAN = 4`; `local_view(settings: Settings) -> LocalView`; `parse_netstat(text: str) -> list[tuple[str, int]]`; `own_label(port: int, settings: Settings) -> str | None` (`settings.port` → `"VibeScan"`, the Ollama URL's port → `"Ollama (VibeScan's local AI)"`); `self_summary(view: LocalView) -> dict` (the `GET /api/network/self` body: `{"label": "This computer", "addresses": [{"ip", "interface"}], "listeners": int, "listeners_source"}`).
- Rules: LAN = IPv4 then IPv6 addresses of interfaces that are up, excluding loopback, link-local (`169.254/16`, `fe80::/10`), `0.0.0.0`, and `VIRTUAL_ADAPTER` names, at most `MAX_LAN`. Listeners = `NET_CONNECTIONS(kind="inet")` rows with `status == "LISTEN"`; bind `loopback` for `127.0.0.0/8` / `::1`, else `exposed`; one row per `(bind, port)` (IPv4 and IPv6 rows of one port collapse, the exposed one wins); `process` from `PROCESS_NAME(pid)` (an `AccessDenied` or `NoSuchProcess` → `None`); `own` from `own_label`. `psutil.AccessDenied` (macOS without root) → `parse_netstat(NETSTAT())`, source `"netstat"`; netstat failing too (`OSError`, `TimeoutExpired`, empty) → no listeners, source `None`.

- [ ] **Step 1: Write the failing tests** (`tests/unit/network/test_local.py`)

```python
from collections import namedtuple
from pathlib import Path

import psutil
import pytest

from app.network import local

Addr = namedtuple("Addr", "ip port")
Conn = namedtuple("Conn", "laddr status pid")
Snic = namedtuple("Snic", "family address netmask broadcast ptp")
Stat = namedtuple("Stat", "isup duplex speed mtu flags")
SAMPLE = Path(__file__).resolve().parent / "fixtures" / "netstat_macos.txt"


@pytest.fixture
def fake_os(monkeypatch):
    conns = [Conn(Addr("127.0.0.1", 8000), "LISTEN", 10), Conn(Addr("0.0.0.0", 5000), "LISTEN", 11),
             Conn(Addr("::", 5000), "LISTEN", 11), Conn(Addr("::1", 11434), "LISTEN", 12),
             Conn(Addr("192.168.1.14", 52144), "ESTABLISHED", 13)]
    addrs = {"en0": [Snic(2, "192.168.1.14", None, None, None), Snic(30, "fe80::1", None, None, None)],
             "vEthernet (WSL)": [Snic(2, "172.20.0.1", None, None, None)],
             "lo0": [Snic(2, "127.0.0.1", None, None, None)], "en7": [Snic(2, "10.0.0.9", None, None, None)]}
    stats = {"en0": Stat(True, 0, 0, 1500, ""), "vEthernet (WSL)": Stat(True, 0, 0, 1500, ""),
             "lo0": Stat(True, 0, 0, 16384, ""), "en7": Stat(False, 0, 0, 1500, "")}
    monkeypatch.setattr(local, "NET_CONNECTIONS", lambda kind: conns)
    monkeypatch.setattr(local, "NET_IF_ADDRS", lambda: addrs)
    monkeypatch.setattr(local, "NET_IF_STATS", lambda: stats)
    monkeypatch.setattr(local, "PROCESS_NAME", {10: "python", 11: "node", 12: "ollama"}.get)
    return conns


def test_listeners_binds_own_labels_and_lan_addresses(fake_os, settings):
    view = local.local_view(settings)
    assert [(i.name, i.ip) for i in view.lan] == [("en0", "192.168.1.14")]
    got = {(lis.port, lis.bind, lis.process, lis.own) for lis in view.listeners}
    assert got == {(8000, "loopback", "python", "VibeScan"), (5000, "exposed", "node", None),
                   (11434, "loopback", "ollama", "Ollama (VibeScan's local AI)")}
    assert view.listeners_source == "psutil"
    assert local.self_summary(view) == {"label": "This computer", "listeners": 3, "listeners_source": "psutil",
                                        "addresses": [{"ip": "192.168.1.14", "interface": "en0"}]}


def test_access_denied_falls_back_to_netstat(fake_os, monkeypatch, settings):
    def denied(kind):
        raise psutil.AccessDenied()
    monkeypatch.setattr(local, "NET_CONNECTIONS", denied)
    monkeypatch.setattr(local, "NETSTAT", lambda: SAMPLE.read_text("utf-8"))
    view = local.local_view(settings)
    assert view.listeners_source == "netstat"
    assert {(lis.ip, lis.port, lis.bind) for lis in view.listeners} == {
        ("127.0.0.1", 8000, "loopback"), ("::", 5000, "exposed"), ("::1", 11434, "loopback")}


def test_no_listener_source_at_all(fake_os, monkeypatch, settings):
    monkeypatch.setattr(local, "NET_CONNECTIONS", lambda kind: (_ for _ in ()).throw(psutil.AccessDenied()))
    monkeypatch.setattr(local, "NETSTAT", lambda: (_ for _ in ()).throw(OSError("no netstat")))
    view = local.local_view(settings)
    assert (view.listeners, view.listeners_source) == ((), None)
```

`netstat_macos.txt` (committed fixture, verbatim):

```
Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  127.0.0.1.8000         *.*                    LISTEN
tcp46      0      0  *.5000                 *.*                    LISTEN
tcp6       0      0  ::1.11434              *.*                    LISTEN
tcp4       0      0  192.168.1.14.52144     17.57.146.20.5223      ESTABLISHED
```

(`*` is `0.0.0.0` for `tcp4` and `::` for `tcp6`/`tcp46`; the port is the text after the last `.`.)

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest -q tests/unit/network/test_local.py` → FAIL (`No module named 'app.network.local'`).
- [ ] **Step 3: Implement `local.py`** per Interfaces (no socket, no DNS).

Windows: `psutil.net_connections` works without admin; `pid` may be `0`/`None` and process names may be denied (→ `None`); adapter names look like `Ethernet`, `Wi-Fi`, `vEthernet (WSL)`. macOS raises `AccessDenied` for non-root callers (hence netstat).

- [ ] **Step 4: Run them and the gates** — PASS, all clean.
- [ ] **Step 5: Commit** — `feat(network): this-computer listeners, LAN addresses and binds`

---

### Task M5-B05: The gate — `validate_payload`, target pinning and the scan plan

**Files:**
- Modify: `backend/app/network/gate.py` (append `validate_payload` and helpers)
- Create: `backend/app/network/plan.py`
- Test: `backend/tests/unit/network/test_gate.py`, `backend/tests/unit/network/test_plan.py`

**Interfaces:**
- Consumes: `kinds.CreateContext`, `ScanPlan`, `AttestationRecord`; `attest.check_attestation`; `netpolicy.network_switch`, `check_target`, `scope_of`, `REFUSAL_COPY`, `NETWORK_CAPS`; `ApiError`; M5-B02 `parse_host`, `normalise`, `NetworkScanCreateIn`, `plan_ports`, `NetScanPlan`, `PlannedPort`, `Probes`; M5-B03 `open_transport`, `TargetUnresolved`, `EgressLedger.records`; M5-B04 `local_view`.
- Produces (`gate.py`): `NET_CATEGORIES = ["exposure", "protocols", "api_auth", "rate_limit", "dos"]`; `LABEL_MAX = 120`; `THIS_MACHINE_KEY = "this_machine"`; `async validate_payload(ctx: CreateContext, body: Mapping[str, Any]) -> ScanPlan` (check order = plan decision 2); `pin(addresses: Sequence[str]) -> str` (first IPv4, else first IPv6); `classify_addresses(addresses) -> Scope` (raises the refusal `ApiError` for any refused address; the widest scope wins: public > private > loopback); `allowlisted(app_settings, host: str, ip: str) -> bool` (`network_allowlist` contains the normalised host or the pinned IP); `refusal(decision) -> ApiError` (`REFUSAL_COPY` status/code/message plus M5's hint).
- Copy (exact; message, hint): `network_disabled` 403 — switch `disabled`: "Network checks are turned off in Settings", "Turn on Allow network checks under Settings → Network checks"; switch `hard_off`: "Network checks are turned off on this computer", "VIBESCAN_NETWORK_OFF is set; ask whoever set up this computer". `target_mismatch` 422: "The two addresses differ", "Type the same address twice". Refusal hints: `target_forbidden` "Type the address of one device you own"; `third_party_target` "Check a device or server you run yourself"; `hosted_platform` "Check the server you run yourself instead"; `invalid_target` "Check the spelling". `target_unresolved` 422: f"This computer cannot find {host}", "Check the name or use its IP address". `public_not_allowed` 403: f"{host} is on the internet and not on your list of allowed servers", "Add it under Settings → Network checks → Allowed servers". `public_confirmation_required` 409: f"{host} is a public address ({ip})", "Confirm that this server is yours". `conflict` 409: f"A check of {label} is already queued or running", "Wait for it to finish or stop it".
- `target_json` (host mode): `{"mode": "host", "label": text[:LABEL_MAX], "host": text, "target_key": text, "ip": pinned, "ips": [...], "scope": scope, "resolved_at": "<ISO Z>", "probes": {...}, "custom_ports": [...]}`; this computer: `{"mode": "this_machine", "label": "This computer", "host": None, "target_key": "this_machine", "ip": "127.0.0.1", "ips": ["127.0.0.1", *lan], "scope": "loopback", "resolved_at": None, "probes", "custom_ports"}`. A label longer than 120 characters is cut to 119 plus "…" here (`[:LABEL_MAX]`), and the foundation clamps it again on insert (R94). `AttestationRecord(target=target_key, retyped=True for host / None for this computer, confirmed_public=attestation.confirmed_public when scope is public else False, text_version="net-v1")`. Resolution runs inside `open_transport("", scope="private", ports=[], cancel=CancelToken())` with an `EgressLedger(sink=None, phase="queued")`; `ScanPlan.egress = tuple(ledger.records)`. IP literals and `localhost` names resolve nothing (no egress row). The duplicate check: a `Scan` with `kind == "network"`, `status in ("queued", "running")` and `func.json_extract(Scan.target_json, "$.target_key") == target_key` (in `asyncio.to_thread`).
- Produces (`plan.py`): `PIN_MAX_AGE_S = 900`; `parse_slots(raw: str | None) -> dict[int, int]`; `build_plan(scan_id: str, target: Mapping[str, Any], settings: Settings, *, view: LocalView | None = None) -> NetScanPlan` — host mode: `plan_ports(custom, seed=scan_id)` on `target["ip"]`, or (plan decision 5) only the slotted ports plus custom ones when `scope == "loopback"` and slots are set; this computer: plan decision 6 from `view or local_view(settings)`, `listeners_source` copied; `caps = NETWORK_CAPS[scope]`; `host = target["host"]` unless it is an IP literal.

- [ ] **Step 1: Write the failing tests** (`tests/unit/network/test_gate.py`)

```python
import pytest

from app.errors import ApiError
from app.jobs.kinds import AttestationRecord, CreateContext
from app.network.gate import validate_payload
from tests.seed import seed_scan

ATT = {"owned": True, "text_version": "net-v1", "retyped": None, "confirmed_public": False}


def body(host=None, **att):
    target = {"mode": "this_machine"} if host is None else {"mode": "host", "host": host}
    retyped = att.pop("retyped", host)
    return {"kind": "network", "target": target, "attestation": {**ATT, "retyped": retyped, **att}}


@pytest.fixture
def ctx(session_factory, settings, resolver):
    resolver.update({"nas.local": ["192.168.1.20"], "dual.test": ["::1", "127.0.0.1"],
                     "mixed.test": ["10.0.0.5", "169.254.169.254"]})
    return lambda **app: CreateContext(session_factory, settings, {"network_enabled": True,
                                                                   "network_allowlist": [], **app})


@pytest.mark.parametrize(("payload", "app", "status", "code"), [
    (body("nas.local"), {"network_enabled": False}, 403, "network_disabled"),
    ({**body("nas.local"), "attestation": None}, {}, 422, "attestation_required"),
    (body("nas.local", text_version="net-v0"), {}, 409, "attestation_outdated"),
    ({**body("nas.local"), "project_id": "p1"}, {}, 422, "validation_error"),
    (body("http://nas.local"), {}, 422, "invalid_target"),
    (body("nas.local", retyped="nas.lan"), {}, 422, "target_mismatch"),
    (body("169.254.169.254"), {}, 403, "target_forbidden"),
    (body("www.github.com"), {}, 403, "third_party_target"),
    (body("MyApp.Vercel.App."), {}, 403, "hosted_platform"),
    (body("ghost.lan"), {}, 422, "target_unresolved"),
    (body("203.0.113.5"), {}, 403, "public_not_allowed"),
    (body("203.0.113.5"), {"network_allowlist": ["203.0.113.5"]}, 409, "public_confirmation_required"),
])
async def test_refusals_in_check_order(ctx, payload, app, status, code):
    with pytest.raises(Exception) as exc:
        await validate_payload(ctx(**app), payload)
    err = exc.value
    got = (err.status, err.code) if isinstance(err, ApiError) else (422, "validation_error")
    assert got == (status, code)


async def test_hard_off_wins_over_everything(ctx, settings, monkeypatch):
    monkeypatch.setattr(settings, "network_off", True)
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(), {"kind": "network"})
    assert (exc.value.code, exc.value.message) == ("network_disabled", "Network checks are turned off on this computer")


async def test_public_confirmation_names_the_address_then_passes(ctx):
    app = {"network_allowlist": ["203.0.113.5"]}
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(**app), body("203.0.113.5"))
    assert exc.value.message == "203.0.113.5 is a public address (203.0.113.5)"
    plan = await validate_payload(ctx(**app), body("203.0.113.5", confirmed_public=True))
    assert plan.target["scope"] == "public" and plan.attestation.confirmed_public is True
```

```python
async def test_host_target_json_attestation_and_resolve_row(ctx):
    plan = await validate_payload(ctx(), body("NAS.local."))
    t = plan.target
    assert {k: t[k] for k in ("mode", "label", "host", "target_key", "ip", "ips", "scope")} == {
        "mode": "host", "label": "nas.local", "host": "nas.local", "target_key": "nas.local",
        "ip": "192.168.1.20", "ips": ["192.168.1.20"], "scope": "private"}
    assert t["resolved_at"].endswith("Z") and plan.mode == "network"
    assert plan.categories == ["exposure", "protocols", "api_auth", "rate_limit", "dos"]
    assert plan.attestation == AttestationRecord("nas.local", True, False, "net-v1")
    assert [r.message.split(" (")[0] for r in plan.egress] == ["resolve nas.local → ok"]


async def test_dual_stack_name_pins_the_first_ipv4_and_never_touches_the_other(ctx, settings):
    from app.network.plan import build_plan
    plan = await validate_payload(ctx(), body("dual.test"))
    assert (plan.target["ip"], plan.target["ips"], plan.target["scope"]) == ("127.0.0.1", ["::1", "127.0.0.1"], "loopback")
    net = build_plan("s1", plan.target, settings)
    assert net.ips == ("127.0.0.1",) and {p.ip for p in net.ports} == {"127.0.0.1"} and net.host == "dual.test"


async def test_one_bad_address_refuses_the_name(ctx):
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(), body("mixed.test"))
    assert (exc.value.status, exc.value.code) == (403, "target_forbidden")


async def test_this_computer_needs_no_retype(ctx):
    plan = await validate_payload(ctx(), body())
    assert (plan.target["label"], plan.target["target_key"], plan.target["scope"]) == ("This computer", "this_machine", "loopback")
    assert plan.attestation.retyped is None and plan.egress == ()


async def test_a_queued_check_of_the_same_target_conflicts(ctx, session_factory):
    seed_scan(session_factory, None, status="queued", kind="network",
              target={"label": "nas.local", "target_key": "nas.local"})
    with pytest.raises(ApiError) as exc:
        await validate_payload(ctx(), body("nas.local"))
    assert (exc.value.status, exc.value.code) == (409, "conflict")


async def test_a_long_name_gets_a_120_character_label(ctx, resolver):
    name = ".".join(["a" * 60] * 4) + ".lan"
    resolver[name] = ["10.0.0.7"]
    plan = await validate_payload(ctx(), body(name))
    assert len(plan.target["label"]) == 120 and plan.target["label"].endswith("…")
```

`test_plan.py`: `parse_slots("6379=50001,443=50002") == {6379: 50001, 443: 50002}`, `parse_slots(None) == {}`; with `settings.network_test_slots = "6379=50001"` a loopback host target plans exactly one port (`6379` → real `50001`) plus its custom ports, while the same slots with a private target plan all 57 on the pinned IP with `real_port == port`; this computer with a `LocalView` of listeners `8000 loopback` and `5000 exposed` and LAN `192.168.1.14` plans `(8000, "127.0.0.1", "loopback")` and `(5000, "192.168.1.14", "exposed")`; with no LAN the exposed one goes to `127.0.0.1`; with `listeners_source None` the plan is the 57 ports on `127.0.0.1`; `caps is NETWORK_CAPS[scope]`.

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest -q tests/unit/network/test_gate.py tests/unit/network/test_plan.py` → FAIL (`cannot import name 'validate_payload'`).
- [ ] **Step 3: Implement** per Interfaces. `validate_payload` is `async` (the contract awaits a coroutine function on the loop); its blocking database reads go through `asyncio.to_thread`. A `pydantic.ValidationError` is left to escape (the foundation converts it to `validation_error`).
- [ ] **Step 4: Run them and the gates** — PASS, all clean.
- [ ] **Step 5: Commit** — `feat(network): ownership gate, address pinning and the scan plan`

---

### Task M5-B06: Ports phase (`net_ports`)

**Files:**
- Create: `backend/app/network/tcp_scan.py`
- Test: `backend/tests/unit/network/test_tcp_scan.py`

**Interfaces:**
- Consumes: M5-B03 `NetTransport.connect`, `OPEN_CONNECTION` seam, `make_plan`, `transport_for`; M5-B02 observation types.
- Produces: `UNREACHABLE_AFTER = 3`; `is_unreachable(exc: OSError) -> bool` (`errno` in `ENETUNREACH`, `EHOSTUNREACH`, or `winerror` in 10051, 10065); `new_obs(plan: NetScanPlan) -> ScanObs` (one `TargetObs` per IP, one `PortObs(state="skipped")` per planned port, labels from the plan); `async run_ports(t: NetTransport, plan: NetScanPlan, obs: ScanObs, *, progress: Progress = _noop) -> PhaseResult`. Per port one `connect(ip, real_port, purpose="connect")`, closed at once: success → `open` + `connect_ms`; `ConnectionRefusedError` → `closed`; `TimeoutError` → `closed` on loopback scope, else `filtered`; unreachable → counted, the third consecutive one sets `reachable = False` and leaves the rest `skipped`. Ports run as tasks (the transport's slot bounds them); `"net_ports"` is added to each touched port's `probed`; progress `done/total` after each port. Result: `ran`; `partial` / `cap_reached` or `time_limit` (an `EgressDenied` `cap_reached` / `wall_exceeded` stops opening and is caught here); `skipped` / `target_unreachable` when every target is unreachable, or has no open port and ≥ 90 % `filtered`. `cancelled` / `killed` propagate.

- [ ] **Step 1: Write the failing tests** — `test_open_closed_and_one_connect_per_port` (a `redis()` on 6379 and `close_slot(3306)`: states `open` / `closed`, `connect_ms >= 0`, the fake got one connection and no bytes, `PhaseResult("ran", None, 2, 2)`); `test_loopback_timeout_is_closed_and_private_timeout_is_filtered` (`OPEN_CONNECTION` monkeypatched to raise `TimeoutError`; loopback plan → `closed`, private plan on `127.0.0.1` → `filtered` and `skipped` / `target_unreachable`); `test_three_unreachable_errors_stop_the_target` (seam raises `OSError(errno.EHOSTUNREACH, "x")`; a 10-port plan → exactly 3 attempts, `reachable is False`, 7 ports `skipped`, result `skipped` / `target_unreachable`; the same with `OSError(winerror=10065)` built via `OSError(None, "x")` plus `exc.winerror = 10065`); `test_cap_reached_stops_opening_and_reports_partial` (caps `max_connections=2`, four slotted ports → two probed, two `skipped`, `PhaseResult("partial", "cap_reached", …)`).
- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest -q tests/unit/network/test_tcp_scan.py` → FAIL (`No module named 'app.network.tcp_scan'`).
- [ ] **Step 3: Implement `tcp_scan.py`** per Interfaces.

Windows: unreachable errors carry `winerror` 10051/10065 with `errno` set to the POSIX name only sometimes, hence both checks; a closed loopback port answers after ~1 s, inside the 1.5 s timeout or as a timeout — both read `closed`.

- [ ] **Step 4: Run them and the gates** — PASS, all clean.
- [ ] **Step 5: Commit** — `feat(network): connect phase with loopback-timeout and unreachable rules`

---

### Task M5-B07: Services phase (`net_services`) — passive banners and identification requests

**Files:**
- Create: `backend/app/network/banners.py`, `backend/app/network/conversations.py`
- Test: `backend/tests/unit/network/test_banners.py` (pure parsers), `backend/tests/unit/network/test_services.py` (against the fakes)

**Interfaces:**
- Consumes: M5-B03 transport and helpers; M5-B06 `new_obs`; M5-B08's `http_request` is **not** used here (HTTP-speaking identification probes run in M5-B08's phase through `id_probe` names starting `http:` / `tls_http:`).
- Produces (`banners.py`): `BANNER_BYTES = 1024`, `BANNER_TIMEOUT_S = 2.0`; `BannerFacts(service: str, product: str | None, version: str | None, banner: str | None, facts: dict)` (frozen); `parse_banner(service: str, data: bytes) -> BannerFacts` — SSH `SSH-2.0-<product>_<version>` (`OpenSSH_9.6` → `("OpenSSH", "9.6")`), FTP/SMTP `220 …`, POP3 `+OK`, IMAP `* OK`, MySQL protocol-10 greeting (version string, `facts["mysql_ssl"]` from the 0x0800 capability bit), Telnet (`0xFF` byte or `login:` → `service "telnet"`, `facts["telnet"] = True`), VNC `RFB 003.00x` (`facts["rfb"]`); `sanitise(data: bytes) -> str` (decoded `latin-1`, control and bidi characters escaped as `\xNN` / `\uNNNN`, ≤ 200 chars).
- Produces (`conversations.py`): `EXCHANGES: dict[str, Callable[[Stream, PortObs], Awaitable[None]]]` keyed by `id_probe` — `ftp_feat` (`FEAT\r\n` → `facts["auth_tls"]`, then `QUIT\r\n`), `smtp_ehlo` (`EHLO vibescan.invalid\r\n` → `facts["starttls"]`, `facts["auth_clear"]`, `facts["auth_mechs"]`, then `QUIT\r\n`), `pop3_capa` (`CAPA\r\n` → `facts["stls"]`, `QUIT\r\n`), `imap_capability` (`a1 CAPABILITY\r\n` → `facts["starttls"]`, `facts["logindisabled"]`, `a2 LOGOUT\r\n`), `pg_sslrequest` (8 bytes → `facts["pg_ssl"] = "S" | "N"`), `redis_ping` (`PING\r\n` → `facts["redis"] = "pong" | "noauth" | "denied" | "other"`), `memcached_version` (`version\r\n` → `facts["memcached_version"]`); `async run_services(t, plan, obs, *, progress=_noop) -> PhaseResult`. Per open port, one connection: never-send and `connect_only` ports are skipped (no connection at all); speaks-first ports (TLS ports 465/993/995 inside a `CERT_NONE` context, `count_tls=False`) read the banner with `read_upto(BANNER_BYTES, timeout=BANNER_TIMEOUT_S)` and write **nothing** before it; then the port's exchange (when it has one and the banner identified the expected service, or the port is silent-first like 5432/6379/11211); custom ports and listener ports outside the plan get a passive read only. A banner that times out records `facts["silent"] = True`, `banner None`. Reads are capped at 1 KiB per reply. Adds `"net_services"` to `probed`. Skipped (`probe_off`) when `probes.banners` is false.

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/network/test_services.py
import asyncio
import time

import pytest

from app.network.conversations import run_services
from app.network.tcp_scan import new_obs, run_ports
from tests.fakes import netbox as fk
from tests.network_helpers import make_plan, transport_for

CASES = [  # (factory, plan port, bytes VibeScan must send, facts expected)
    (fk.ssh, 22, b"", {"product": "OpenSSH", "version": "9.6"}),
    (fk.ftp, 21, b"FEAT\r\nQUIT\r\n", {"auth_tls": False}),
    (fk.smtp, 25, b"EHLO vibescan.invalid\r\nQUIT\r\n", {"starttls": False, "auth_clear": True}),
    (fk.pop3, 110, b"CAPA\r\nQUIT\r\n", {"stls": False}),
    (fk.imap, 143, b"a1 CAPABILITY\r\na2 LOGOUT\r\n", {"starttls": False}),
    (fk.postgres, 5432, bytes.fromhex("0000000804d2162f"), {"pg_ssl": "N"}),
    (fk.redis, 6379, b"PING\r\n", {"redis": "pong"}),
    (lambda: fk.redis(auth=True), 6379, b"PING\r\n", {"redis": "noauth"}),
    (fk.memcached, 11211, b"version\r\n", {"memcached_version": "1.6.21"}),
    (fk.telnet, 23, b"", {"telnet": True}),
    (fk.mysql, 3306, b"", {"version": "8.0.36", "mysql_ssl": False}),
]


async def scan(box, slots, **kw):
    plan = make_plan(slots, **kw)
    obs = new_obs(plan)
    async with transport_for(plan) as t:
        await run_ports(t, plan, obs)
        result = await run_services(t, plan, obs)
    return obs.targets["127.0.0.1"], result


@pytest.mark.parametrize(("factory", "port", "sent", "facts"), CASES)
async def test_each_service_gets_exactly_its_bytes_and_yields_its_facts(netbox, factory, port, sent, facts):
    fake = netbox.add(factory(), plan_port=port)
    target, result = await scan(netbox, netbox.slots())
    p = target.ports[port]
    got = {**p.facts, "product": p.product, "version": p.version}
    assert {k: got[k] for k in facts} == facts
    assert fake.received_all == sent and fake.violations == [] and result.status == "ran"
    assert "net_services" in p.probed


async def test_silent_speaks_first_port_times_out_and_closes(netbox):
    quiet = netbox.add(fk.silent(), plan_port=22)
    netbox.add(fk.redis(), plan_port=6379)
    started = time.monotonic()
    target, _ = await scan(netbox, netbox.slots())
    assert time.monotonic() - started < 3.5
    p = target.ports[22]
    assert (p.state, p.product, p.banner, p.facts) == ("open", None, None, {"silent": True})
    assert target.ports[6379].facts["redis"] == "pong"
    await asyncio.sleep(0.1)
    assert quiet.received_all == b"" and quiet.open_now == 0


async def test_never_send_custom_port_gets_one_connect_and_nothing_else(netbox):
    printer = netbox.add(fk.silent(), plan_port=9100)
    await scan(netbox, {}, custom={9100: printer.port})
    assert len(printer.conns) == 1 and printer.received_all == b""


async def test_banners_off_skips_the_phase(netbox):
    netbox.add(fk.ssh(), plan_port=22)
    from app.network.observations import Probes
    _, result = await scan(netbox, netbox.slots(), probes=Probes(banners=False))
    assert (result.status, result.reason) == ("skipped", "probe_off")
```

`test_banners.py`: `parse_banner("ssh", b"SSH-2.0-OpenSSH_9.6\r\n")` → product/version; `parse_banner("vnc", b"RFB 003.008\n").facts == {"rfb": "003.008"}`; a banner with `\x1b[31m` and `‮` stores escaped text, never the raw bytes; a 5 KiB banner stores ≤ 200 chars.

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest -q tests/unit/network/test_banners.py tests/unit/network/test_services.py` → FAIL (missing modules).
- [ ] **Step 3: Implement** both modules per Interfaces.

Windows: no protocol differences; a peer that closes after `QUIT` may raise `ConnectionResetError` (WinError 10054) instead of EOF — treat it as end of reply.

- [ ] **Step 4: Run them and the gates** — PASS, all clean.
- [ ] **Step 5: Commit** — `feat(network): passive banners and fixed identification requests`

---

### Task M5-B08: HTTP phase (`net_http`) — h11 client, console paths, fingerprints, SPA canary

**Files:**
- Create: `backend/app/network/http_probe.py`, `backend/app/network/consoles.py`
- Test: `backend/tests/unit/network/test_http_probe.py`, `backend/tests/unit/network/test_consoles.py`

**Interfaces:**
- Consumes: `h11`; M5-B03 `NetTransport.connect(log=False)`, `http_slot`, `ledger.add`, `session.count("http")`; M5-B07 `sanitise`.
- Produces (`http_probe.py`): `USER_AGENT`; `HEADER_BYTES = 16384`, `BODY_BYTES = 65536`, `HEADER_TIMEOUT_S = 5.0`, `BODY_TIMEOUT_S = 5.0`; `HttpResponse(status: int, reason: str, headers: tuple[tuple[str, str], ...], body: bytes, truncated: bool, ms: int)` (frozen) with `header(name) -> str | None`; `class HttpError(Exception)` (`.reason`: `connect | timeout | too_large | protocol`); `host_header(host: str | None, ip: str, port: int, scheme: str) -> str` (typed host or IP — IPv6 in brackets — plus `:port` unless 80/http or 443/https); `async http_request(t, ip, port, *, scheme: Literal["http", "https"], host: str | None, path: str, method: Literal["GET", "HEAD"] = "GET", purpose: str = "http") -> HttpResponse`. Sends exactly `Host`, `User-Agent`, `Accept: */*`, `Connection: close`; `https` uses a `CERT_NONE` context with SNI = `host` (none for IPs); `t.session.count("http")` and `totals.http_requests += 1` per request; inside `t.http_slot(ip)`; one ledger row `http <ip>:<port> → <status> (<ms> ms) · <method> <path>` (failures: outcome `error`, detail the reason); never reads beyond the caps (the socket is closed with the rest unread).
- Produces (`consoles.py`): `TIER_A`, `TIER_B`, `HEAD_ONLY` (spec §6.5 table, in that order); `LOGIN_PATHS = ("/login", "/signin", "/api/auth/login", "/auth/login", "/user/login")`; `FINGERPRINTS: dict[str, Callable[[HttpResponse], str | None]]` keyed by path (returns the signature name); `ROOT_SIGNATURES: tuple[tuple[str, re.Pattern[bytes]], ...]` (landing pages: `django_debug`, `werkzeug_debugger`, `laravel_debug`, `spring_whitelabel`, `express_default`, `nextjs_dev`, `vite_dev`, `directory_listing`, `phpmyadmin`, `adminer`, `pgadmin`, `grafana`, `jenkins`, `kibana`, `rabbitmq`, `minio`, `portainer`, `gradio`, `streamlit`, `jupyter`); `length_bucket(n) -> str` (`0`, `<1k`, `<16k`, `<64k`, `64k+`); `env_summary(body: bytes) -> dict` (`{"keys": n, "key_names": [...]}`, names only for `*_SECRET|*_KEY|*_TOKEN|*PASSWORD*|DATABASE_URL`); `classify(path, method, resp, fallback) -> HttpPath` (spec §6.5 rules; 3xx to a `LOGIN_PATHS` location → `protected`); `async run_http(t, plan, obs, *, progress=_noop) -> PhaseResult`.
- Phase rules: services = open ports with `spec.http`, every port whose `tls` flag or custom silent read suggests TLS, plus `http:`/`tls_http:` identification ports. Scheme: try `https` first on TLS-flagged ports, `http` on the rest; a port answering both is recorded once as `https`. Per service: `GET /` (title ≤ 120 chars, `password_form`, `server`, `x_powered_by`, `hsts`, `landing`, same-origin `location` or only the other host), then `GET /vibescan-<16 hex>-check` (a 200 becomes the fallback signature: status + length bucket + title + sha256 of the body), then tier A, tier B while `t.remaining("http") >= len(TIER_B) + len(HEAD_ONLY)`, then `HEAD` for `HEAD_ONLY`; services identified by an `http:<name>` / `tls_http:<name>` probe run that probe's fixed requests (spec §6.4 table) instead of the path list and set `facts` (`docker_open` + `engine_version`, `es_open`, `couch_admin_party`, `etcd_open`, `api_open`, `open`, `local_ai`, `inspector_open`, `jupyter_no_token`, `kubelet_pods_status`, `k8s_version_status`; status-only probes never read the body). Result `ran` when ≥ 1 service answered; `partial`/`cap_reached` when tier B or HEAD was cut; `skipped`/`no_http_service` when none answered; `skipped`/`probe_off` when `probes.http` is false. Bodies stay inside the function; only `HttpObs`/`HttpPath` leave it.

Windows: none beyond M5-B03 (h11 is pure Python).

- [ ] **Step 1: Write the failing tests**

```python
# tests/unit/network/test_consoles.py
import dataclasses
import json

from app.netpolicy import NETWORK_CAPS
from app.network.consoles import run_http
from app.network.tcp_scan import new_obs, run_ports
from tests.fakes import netbox as fk
from tests.network_helpers import make_plan, transport_for

SECRETS = (b"fake-jwt-secret-value", b"fake-db-password")


async def http_scan(slots, **kw):
    plan = make_plan(slots, **kw)
    obs = new_obs(plan)
    async with transport_for(plan) as t:
        await run_ports(t, plan, obs)
        result = await run_http(t, plan, obs)
    return obs, result, t


async def test_http_app_paths_are_classified_and_secrets_never_leave(netbox):
    app = netbox.add(fk.http_app(), plan_port=8080)
    obs, result, _ = await http_scan(netbox.slots())
    h = obs.targets["127.0.0.1"].ports[8080].http
    exposed = {p.path: p.signature for p in h.paths if p.cls == "exposed"}
    assert exposed == {"/.env": "dotenv", "/.git/HEAD": "git_head", "/actuator/env": "actuator_env",
                       "/phpmyadmin/": "phpmyadmin", "/docs": "swagger_ui", "/openapi.json": "openapi",
                       "/graphql": "graphql_explorer", "/metrics": "prometheus_metrics"}
    env = next(p for p in h.paths if p.path == "/.env")
    assert env.extra == {"keys": 3, "key_names": ["JWT_SECRET", "DATABASE_URL"]}
    assert (h.scheme, h.title, h.password_form, h.server, h.x_powered_by) == (
        "http", "Shop login", True, "fakehttpd/2.4.1", "Express")
    assert ("HEAD", "/backup.sql") in app.requests and app.violations == []
    assert {m for m, _ in app.requests} <= {"GET", "HEAD"} and result.status == "ran"
    dumped = json.dumps(dataclasses.asdict(obs), default=str).encode()
    assert not any(s in dumped for s in SECRETS)


async def test_request_headers_are_exactly_the_four(netbox):
    app = netbox.add(fk.http_app(), plan_port=8080)
    await http_scan(netbox.slots(), host="localhost")
    h = app.seen_headers[0]
    assert set(h) == {"host", "user-agent", "accept", "connection"}
    assert h["host"] == "localhost:8080" and h["user-agent"].startswith("VibeScan/")
    assert h["user-agent"].endswith(" (owner-attested read-only check)") and h["connection"] == "close"


async def test_a_spa_answering_everything_exposes_nothing(netbox):
    netbox.add(fk.http_spa(), plan_port=5173)
    obs, _, _ = await http_scan(netbox.slots())
    assert [p.path for p in obs.targets["127.0.0.1"].ports[5173].http.paths if p.cls == "exposed"] == []


async def test_redirects_are_recorded_not_followed(netbox):
    r = netbox.add(fk.http_redirect(), plan_port=3000)
    obs, _, _ = await http_scan(netbox.slots())
    h = obs.targets["127.0.0.1"].ports[3000].http
    assert (h.status, h.location) == (302, "elsewhere.test")
    assert next(p for p in h.paths if p.path == "/admin").cls == "protected"
    assert all(target != "/login" for _, target in r.requests[:2])


async def test_a_big_body_is_cut_at_64_kib(netbox):
    netbox.add(fk.http_big(), plan_port=8000)
    from app.network.http_probe import http_request
    plan = make_plan(netbox.slots())
    async with transport_for(plan) as t:
        resp = await http_request(t, "127.0.0.1", netbox.slots()[8000], scheme="http", host=None, path="/")
    assert (len(resp.body), resp.truncated) == (65536, True)


async def test_a_small_http_budget_cuts_tier_b_and_reports_cap_reached(netbox):
    netbox.add(fk.http_app(), plan_port=8080)
    caps = dataclasses.replace(NETWORK_CAPS["loopback"], max_http=20)
    _, result, _ = await http_scan(netbox.slots(), caps=caps)
    assert (result.status, result.reason) == ("partial", "cap_reached")


async def test_docker_identification_replaces_the_path_list(netbox):
    d = netbox.add(fk.docker(), plan_port=2375)
    obs, _, _ = await http_scan(netbox.slots())
    p = obs.targets["127.0.0.1"].ports[2375]
    assert p.facts == {"docker_open": True, "engine_version": "24.0.7"}
    assert d.requests == [("GET", "/_ping"), ("GET", "/version")]
```

`test_http_probe.py`: `host_header("nas.local", "10.0.0.5", 8080, "http") == "nas.local:8080"`, `host_header(None, "::1", 443, "https") == "[::1]"`, `host_header(None, "10.0.0.5", 80, "http") == "10.0.0.5"`; one ledger row per request matching `http 127\.0\.0\.1:\d+ → 200 \(\d+ ms\) · GET /`, and `totals.rows == totals.connections`; `env_summary(b"APP=1\nB_TOKEN=x\n") == {"keys": 2, "key_names": ["B_TOKEN"]}` and `env_summary(b"<html>APP=1\nKEY=2</html>") == {"keys": 0, "key_names": []}` (HTML is never a dotenv file).

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest -q tests/unit/network/test_http_probe.py tests/unit/network/test_consoles.py` → FAIL (missing modules).
- [ ] **Step 3: Implement** both modules per Interfaces; fingerprint regexes and title lists are data tables in `consoles.py` (spec §6.5 "Fingerprints" list is the minimum).
- [ ] **Step 4: Run them and the gates** — PASS, all clean.
- [ ] **Step 5: Commit** — `feat(network): read-only HTTP client, console paths and SPA-safe fingerprints`

---

### Task M5-B09: TLS phase (`net_tls`) — handshakes, local capability, certificate facts, grade

**Files:**
- Create: `backend/app/network/tls_check.py`
- Test: `backend/tests/unit/network/test_tls_grade.py` (pure), `backend/tests/unit/network/test_tls_check.py` (against the fakes)

**Interfaces:**
- Consumes: `ssl`, `certifi`, `cryptography.x509`; M5-B03 `connect(ssl_ctx=…, server_hostname=…, count_tls=True, purpose="tls")`, `Stream.peer_der`, `Stream.ssl_object`; M5-B01 `pki`, `tls_http`, `server_context`.
- Produces: `HANDSHAKE_TIMEOUT_S = 5.0`; `EXTRA_CA_PEM: bytes | None = None` (tests put the fake CA here; app code never sets it); `LocalTls(legacy_versions: bool, weak_ciphers: bool)` (frozen); `local_tls() -> LocalTls` (`functools.cache`; builds a TLSv1/TLSv1.1 client context with `set_ciphers("ALL:@SECLEVEL=0")` and a context with `set_ciphers("RC4:3DES:NULL:EXPORT:aNULL:eNULL:@SECLEVEL=0")`; an `ssl.SSLError` or `ValueError` while building means the local library cannot offer it); `HANDSHAKES: tuple[tuple[str, Callable[[], ssl.SSLContext]], ...]` = the eight rows of spec §7.2 with names `default`, `verify`, `tls1_3`, `tls1_2`, `tls1_1`, `tls1_0`, `broken`, `static_rsa` (row 1 adds `set_ciphers("DEFAULT:@SECLEVEL=0")`, plan decision 10; row 2 loads `load_default_certs()`, `certifi.where()` and `EXTRA_CA_PEM`); `cert_facts(der: bytes, *, now: datetime) -> CertFacts` (SAN DNS/IP ≤ 20, `key` like `"RSA 2048"` / `"EC P-256"` / `"Ed25519"`, `sig_hash` lower-case name, `self_signed` = issuer == subject and `cert.verify_directly_issued_by(cert)` passes, timestamps ISO Z, parse failure → `None` + a warn event by the caller); `name_matches(facts: CertFacts, name: str) -> bool` (exact SAN DNS / IP match, one-label `*.` wildcard); `grade(t: TlsObs, *, missing_hsts: bool) -> str` (pure, plan decision 10 and spec §7.4, `?` suffix when any of rows 5–8 is `unavailable`); `async assess_port(t, ip, port, *, sni: str | None, name: str, missing_hsts: bool) -> TlsObs`; `async run_tls(t, plan, obs, *, progress=_noop) -> PhaseResult`.
- Row outcomes: success → `offered`; a server alert after the ClientHello (`TLSV1_ALERT_PROTOCOL_VERSION`, `SSLV3_ALERT_HANDSHAKE_FAILURE`, `TLSV1_ALERT_INSUFFICIENT_SECURITY`, `NO_SHARED_CIPHER`, a reset or EOF) → `not_offered`; a local refusal before any byte (`NO_PROTOCOLS_AVAILABLE`, `UNSUPPORTED_PROTOCOL`, `NO_CIPHERS_AVAILABLE`, `NO_CIPHER_MATCH`, or `local_tls()` already false) → `unavailable` and **no connection**; row 1 failing → `error = "handshake_failed"`, grade `?`, remaining rows `not_tested`. `trusted` per plan decision 10 from `SSLCertVerificationError.verify_code`; `name_ok` from `name_matches(cert, sni or ip)`. Ports: plan `tls` ports, web-family ports whose HTTP phase used `https`, then silent custom ports, until `t.remaining("tls") < 8`; the rest get `TlsObs(grade="?", …)` and the phase is `partial` / `cap_reached`. `limited = True` when any row was `unavailable`; the phase is then `partial` / `tls_probe_limited`. `skipped` / `probe_off` when `probes.tls` is false. Adds `"net_tls"` to `probed`.

- [ ] **Step 1: Write the failing grade tests** (`tests/unit/network/test_tls_grade.py`)

```python
import pytest

from app.network.observations import CertFacts, TlsObs
from app.network.tls_check import grade

GOOD = dict(subject="localhost", issuer="VibeScan Test CA", sans=["localhost"], serial="01",
            not_before="2026-01-01T00:00:00Z", not_after="2027-01-01T00:00:00Z", days_left=90,
            key="RSA 2048", key_bits=2048, sig_hash="sha256", self_signed=False, trusted=True, name_ok=True)
MODERN = {"tls1_3": "offered", "tls1_2": "offered", "tls1_1": "not_offered", "tls1_0": "not_offered"}
SAFE = {"broken": "not_offered", "static_rsa": "not_offered"}


def obs(cert=None, versions=None, weak=None):
    return TlsObs("", {**MODERN, **(versions or {})}, {}, {**SAFE, **(weak or {})},
                  CertFacts(**{**GOOD, **(cert or {})}), None, False)


@pytest.mark.parametrize(("o", "public", "expected"), [
    (obs(), False, "A"),
    (obs(), True, "B"),
    (obs(cert={"days_left": -1}), False, "F"),
    (obs(weak={"broken": "offered"}), False, "F"),
    (obs(cert={"key": "RSA 1000", "key_bits": 1000}), False, "F"),
    (obs(versions={"tls1_0": "offered"}), False, "C"),
    (obs(cert={"self_signed": True, "trusted": False}), False, "C"),
    (obs(cert={"name_ok": False}), False, "C"),
    (obs(cert={"sig_hash": "sha1"}), False, "C"),
    (obs(cert={"key": "RSA 1024", "key_bits": 1024}), False, "C"),
    (obs(weak={"static_rsa": "offered"}), False, "B"),
    (obs(cert={"days_left": 20}), False, "B"),
    (obs(versions={"tls1_3": "not_offered"}), False, "B"),
    (obs(versions={"tls1_1": "unavailable", "tls1_0": "unavailable"},
         weak={"broken": "unavailable", "static_rsa": "unavailable"}), False, "A?"),
    (TlsObs("?", {}, {}, {}, None, "handshake_failed", False), False, "?"),
])
def test_grade_table(o, public, expected):
    assert grade(o, missing_hsts=public) == expected
```

(`missing_hsts=True` means "public scope and the HTTPS root sent no HSTS"; `run_tls` passes `plan.scope == "public" and http is not None and not http.hsts`.)

- [ ] **Step 2: Write the failing handshake tests** (`tests/unit/network/test_tls_check.py`)

```python
import pytest

from app.network import tls_check
from app.network.tls_check import LocalTls, assess_port, local_tls
from tests.fakes import netbox as fk
from tests.network_helpers import make_plan, transport_for


@pytest.fixture(autouse=True)
def trust_the_fake_ca(pki, monkeypatch):
    monkeypatch.setattr(tls_check, "EXTRA_CA_PEM", pki.ca_pem)


async def assess(box, pair, *, sni="localhost", **server):
    fake = box.add(fk.tls_http(pair, **server), plan_port=443)
    plan = make_plan(box.slots(), host=sni)
    async with transport_for(plan) as t:
        o = await assess_port(t, "127.0.0.1", fake.port, sni=sni, name=sni or "127.0.0.1", missing_hsts=False)
        return o, t, fake


def mark(base):
    return base + ("?" if not (local_tls().legacy_versions and local_tls().weak_ciphers) else "")


async def test_a_modern_valid_endpoint(netbox, pki):
    o, t, _ = await assess(netbox, pki.valid)
    assert (o.cert.trusted, o.cert.name_ok, o.cert.self_signed) == (True, True, False)
    assert (o.versions["tls1_3"], o.versions["tls1_2"], o.weak["static_rsa"]) == ("offered", "offered", "not_offered")
    assert o.grade == mark("A") and t.ledger.totals.handshakes <= 8


@pytest.mark.parametrize(("pair", "expected", "check"), [
    ("self_signed", "C", lambda c: c.self_signed and c.trusted is False),
    ("expired_self_signed", "F", lambda c: c.days_left < 0),
    ("expiring_7d", "B", lambda c: 6 <= c.days_left <= 7 and c.trusted),
    ("wrong_host", "C", lambda c: c.name_ok is False and c.trusted),
    ("rsa1024", "C", lambda c: c.key == "RSA 1024"),
])
async def test_certificate_problems(netbox, pki, pair, expected, check):
    o, _, _ = await assess(netbox, getattr(pki, pair))
    assert check(o.cert) and o.grade.rstrip("?") == expected


async def test_sha1_signature_if_the_library_could_make_one(netbox, pki):
    if pki.sha1 is None:
        pytest.skip("cryptography refused to sign with SHA-1 on this machine")
    o, _, _ = await assess(netbox, pki.sha1)
    assert o.cert.sig_hash == "sha1" and o.grade.rstrip("?") == "C"


async def test_tls12_only_server(netbox, pki):
    import ssl
    o, _, _ = await assess(netbox, pki.valid, max_version=ssl.TLSVersion.TLSv1_2)
    assert o.versions["tls1_3"] == "not_offered" and o.grade.rstrip("?") == "B"


async def test_legacy_versions_offered_or_unavailable_never_a_false_pass(netbox, pki):
    import ssl
    o, _, _ = await assess(netbox, pki.valid, min_version=ssl.TLSVersion.TLSv1, ciphers="ALL")
    if local_tls().legacy_versions:
        assert o.versions["tls1_0"] == "offered" and o.grade.rstrip("?") == "C"
    else:
        assert o.versions["tls1_0"] == "unavailable" and o.limited


async def test_a_machine_that_cannot_offer_legacy_tls_reports_unavailable(netbox, pki, monkeypatch):
    monkeypatch.setattr(tls_check, "local_tls", lambda: LocalTls(False, False))
    o, t, _ = await assess(netbox, pki.valid)
    assert {o.versions["tls1_1"], o.versions["tls1_0"], o.weak["broken"], o.weak["static_rsa"]} == {"unavailable"}
    assert o.limited and o.grade == "A?" and t.ledger.totals.handshakes == 4


async def test_sni_required_endpoint(netbox, pki):
    named, _, fake = await assess(netbox, pki.valid, require_sni=True)
    assert named.grade != "?" and "localhost" in fake.server_names
    netbox.stop(fake)
    bare, _, _ = await assess(netbox, pki.valid, sni=None, require_sni=True)
    assert (bare.grade, bare.error) == ("?", "handshake_failed")
    assert set(bare.versions.values()) == {"not_tested"}
```

Also in this file: `test_run_tls_marks_partial_when_limited` (monkeypatched `LocalTls(False, False)`, one TLS port → `PhaseResult("partial", "tls_probe_limited", …)`), and `test_run_tls_skips_when_off` (`Probes(tls=False)` → `skipped` / `probe_off`). The SNI test's IP case pins Review Focus 3 together with M5-B11's `test_sni_failure_produces_no_tls_or_plaintext_finding`.

- [ ] **Step 3: Run to verify they fail** — `cd backend && uv run pytest -q tests/unit/network/test_tls_grade.py tests/unit/network/test_tls_check.py` → FAIL (`No module named 'app.network.tls_check'`).
- [ ] **Step 4: Implement `tls_check.py`** per Interfaces. Each row is its own connection through `t.connect(..., ssl_ctx=ctx, server_hostname=sni, count_tls=True, purpose="tls")`, closed right after the handshake; nothing is sent inside the session.

Windows: uv's standalone CPython ships OpenSSL 3 on Windows and macOS; `@SECLEVEL=0` usually re-enables TLS 1.0/1.1 and 3DES, while RC4 lives in the legacy provider (so `weak_ciphers` is likely `False`); `load_default_certs()` reads the Windows `CA`/`ROOT` stores. The tests accept either OpenSSL answer; the builder records `local_tls()` on the dev Mac in the commit body, and M5-F06's dispatch run proves the Windows suite.

- [ ] **Step 5: Run them and the gates** — PASS, all clean.
- [ ] **Step 6: Commit** — `feat(network): TLS handshakes, certificate facts and a deterministic grade`

---

### Task M5-B10: Rate-limit phase (`net_ratelimit`, opt-in, ≤ 20 GETs)

**Files:**
- Create: `backend/app/network/ratelimit.py`
- Test: `backend/tests/unit/network/test_ratelimit.py`

**Interfaces:**
- Consumes: M5-B08 `http_request`, `LOGIN_PATHS`; `NetworkCaps.ratelimit_requests` (20), `ratelimit_spacing_s` (0.5); M5-B02 `RateLimitObs`.
- Produces: `SLOW_FLOOR_S = 1.0`, `SLOW_FACTOR = 3.0`, `SLOW_PAUSE_S = 2.0` (module attributes, tests lower them); `LIMIT_HEADERS = ("ratelimit-limit", "ratelimit-remaining", "ratelimit-reset", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset", "retry-after")`; `Candidate(ip: str, port: int, scheme: str, path: str, host: str | None)` (frozen); `pick_candidate(plan: NetScanPlan, obs: ScanObs) -> Candidate | None` (https services before http, then plan order; the first `LOGIN_PATHS` entry whose recorded status is 200, 401 or 405; else a root with `password_form` → `/`); `async probe(t, cand, *, requests: int, spacing_s: float, sleep=asyncio.sleep, clock=time.monotonic) -> RateLimitObs`; `async run_ratelimit(t, plan, obs, *, progress=_noop, sleep=asyncio.sleep, clock=time.monotonic) -> PhaseResult` (sets `obs.rate_limit`).
- Probe rules: sequential, one fresh connection per request, `GET` only, the next request starts no earlier than `spacing_s` after the previous one started (`await sleep(max(0, spacing_s - elapsed))`); stop on `429` or `503` + `Retry-After` → `limited` (`first_429_at` = the probe request number); other `5xx` → `stopped` / `server_errors`; an `HttpError` → `stopped` / `connection_error`; a response slower than both `SLOW_FLOOR_S` and `SLOW_FACTOR` × the median of the first three → one `sleep(SLOW_PAUSE_S)` and one retry, still slow → `stopped` / `slow`; `EgressDenied` cancelled/killed propagates. After `requests` non-limit answers: any `LIMIT_HEADERS` seen → `headers_only`, else `not_observed`. Headers are recorded by name only. Phase result: `ran` for `limited`/`headers_only`/`not_observed`; `partial` / `server_errors` for any `stopped`; `skipped` / `probe_off` (switch off), `no_http_service` (no HTTP service answered), `no_login_page` (no candidate). The phase-end event says "Login rate limit: <outcome> after <n> requests".

- [ ] **Step 1: Write the failing tests**

```python
import pytest

from app.network import ratelimit
from app.network.ratelimit import Candidate, probe
from tests.fakes import netbox as fk
from tests.network_helpers import make_plan, transport_for


class FakeTime:
    def __init__(self):
        self.now, self.sleeps = 0.0, []

    def clock(self):
        return self.now

    async def sleep(self, s):
        self.sleeps.append(round(s, 3))
        self.now += s


async def run(box, factory, plan_port=80, **kw):
    fake = box.add(factory, plan_port=plan_port)
    plan = make_plan(box.slots())
    clock = FakeTime()
    async with transport_for(plan) as t:
        rl = await probe(t, Candidate("127.0.0.1", fake.port, "http", "/login", None), requests=20,
                         spacing_s=0.5, sleep=clock.sleep, clock=clock.clock, **kw)
    return rl, fake, clock


async def test_limited_after_the_fifth_answer(netbox):
    rl, fake, _ = await run(netbox, fk.http_limited(limit=5))
    assert (rl.outcome, rl.requests, rl.first_429_at) == ("limited", 6, 6)
    assert rl.statuses == [200] * 5 + [429] and "retry-after" in rl.headers
    assert len(fake.requests) == 6 and fake.violations == []


async def test_429_on_the_first_request_stops_at_once(netbox):
    rl, fake, clock = await run(netbox, fk.http_limited(limit=0))
    assert (rl.outcome, rl.requests, rl.first_429_at) == ("limited", 1, 1)
    assert len(fake.requests) == 1 and clock.sleeps == []


async def test_twenty_unlimited_answers_half_a_second_apart(netbox):
    rl, fake, clock = await run(netbox, fk.http_app(), plan_port=8080)
    assert (rl.outcome, rl.requests, rl.first_429_at) == ("not_observed", 20, None)
    assert clock.sleeps == [0.5] * 19 and {m for m, _ in fake.requests} == {"GET"}


async def test_a_server_error_stops_the_probe(netbox):
    rl, fake, _ = await run(netbox, fk.http_flaky(fail_at=3))
    assert (rl.outcome, rl.stop_reason, rl.requests) == ("stopped", "server_errors", 3)
    assert len(fake.requests) == 3


async def test_limit_headers_without_a_429(netbox):
    rl, _, _ = await run(netbox, fk.http_rate_headers())
    assert (rl.outcome, rl.requests) == ("headers_only", 20) and "ratelimit-limit" in rl.headers


async def test_a_slow_server_gets_one_pause_then_the_probe_stops(netbox, monkeypatch):
    monkeypatch.setattr(ratelimit, "SLOW_FLOOR_S", 0.1)
    rl, _, clock = await run(netbox, fk.http_slow_login(slow_from=4, delay_s=0.4))
    assert (rl.outcome, rl.stop_reason, rl.requests) == ("stopped", "slow", 5)
    assert 2.0 in clock.sleeps
```

Also `test_pick_candidate` (pure, hand-built `ScanObs`: an https service with `/signin` 401 wins over an http one with `/login` 200; a root with a password field and no login path gives `/`; nothing gives `None`) and `test_phase_skip_reasons` (`probe_off`, `no_http_service`, `no_login_page`).

The fake clock advances only in `sleep`, so `FakeTime` measures 0 s per real request; the slow test uses real response time against the lowered `SLOW_FLOOR_S` (the median of the first three ≈ 0, so 3× median < floor and the floor decides).

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest -q tests/unit/network/test_ratelimit.py` → FAIL (`No module named 'app.network.ratelimit'`).
- [ ] **Step 3: Implement `ratelimit.py`** per Interfaces.

Windows: the real-time case (slow test) uses 0.4 s delays against a 0.1 s floor, far above the ~15.6 ms timer granularity; spacing is asserted only through the fake clock.

- [ ] **Step 4: Run them and the gates** — PASS, all clean.
- [ ] **Step 5: Commit** — `feat(network): opt-in, GET-only login rate-limit probe`

---

### Task M5-B11: Rules, findings mapping and remediation templates

**Files:**
- Create: `backend/app/network/rules.py`, `backend/app/network/mapper.py`, `backend/app/network/remediation/<name>.md` (40 files, one per rule)
- Test: `backend/tests/unit/network/test_rules.py`, `backend/tests/unit/network/test_mapper.py`

**Interfaces:**
- Consumes: `FindingDraft`; `CATEGORY_META` (for `owasp`); M5-B02 observation types; M5-B07 `sanitise`.
- Produces (`rules.py`): `Rule(name: str, category: str, cwe: str | None, severity: tuple[str | None, str | None, str | None], confidence: str, phase: str)` (frozen; `severity` = loopback, private, public; `None` = "—"); `RULES: dict[str, Rule]` (spec §8.2, 40 rows); `RULE_PREFIX = "vibescan.net."`; `rule_id(name) -> str`; `TITLES: dict[str, str]` (format strings with `{service}`, `{location}`, `{path}`, `{keys}`, `{grade}`); `phase` = the phase whose re-probe can resolve the rule (`net_ports` for port-level and listener rules, `net_services`, `net_http`, `net_tls`, `net_ratelimit`).
- Produces (`mapper.py`): `MapContext(target_key: str, host: str | None, scope: Scope, this_machine: bool)` (frozen); `severity_for(rule: Rule, scope: Scope, *, bind: str | None = None, raise_to: str | None = None) -> str | None` (this computer: `exposed` → private column, `loopback` → loopback column; `raise_to` lifts a non-loopback, non-None value to at least that severity); `map_target(target: TargetObs, ctx: MapContext) -> list[FindingDraft]`; `map_rate_limit(rl: RateLimitObs | None, ctx: MapContext) -> list[FindingDraft]`; `render_remediation(name: str, values: Mapping[str, str]) -> str` (reads `remediation/<name>.md` once; placeholders `{host}` `{port}` `{service}` `{keys}` filled with `escape_text` values; first paragraph = why, the rest = fix).
- Draft fields: `source_tool="network"`, `rule_id`, `category`, `severity = severity_static`, `confidence` (rule default; `db_port_exposed` `high` when the service was identified, `medium` otherwise; `version_disclosed`/`tls_*` `high`; `admin_api_unauth` `low`), `cwe`, `owasp = CATEGORY_META[category]["owasp"]`, `file/line_start/line_end = None`, `context = []`, `snippet` ≤ 200 chars (`"127.0.0.1:6379 redis → +PONG"`), `title` from `TITLES` ≤ 200 chars, `remediation`, `evidence = {"kind": "network", "subject": f"{target_key}:{port}{path}", "location": f"{host or ip}:{port}{path}", "target_key", "host", "ip", "port", "scheme", "path", "method", "status", "service", "product", "version", "banner", "headers": {...}, "tls": {...}, "bind", "process", "observed": [...], "probe"}` with absent keys omitted. `subject_for(target_key: str, port: int, path: str, discriminator: str = "") -> str` applies plan decision 4's 300-char cap (R94). Every rule fires at most once per `(port, path)`; the consolidated `listeners_loopback` row uses port 0, path `""` and subject `f"{target_key}:0#loopback"`. Plan decision 9 governs the variants; also `source_repo_exposed` on `/.DS_Store` → `medium`, `ftp_plaintext` with `auth_tls` → `low`, `smtp_no_starttls` with `auth_clear` → `high` (private/public), `tls_cert_expired` for a not-yet-valid certificate → `medium`, `tls_weak_key` RSA < 1024 → `high`, `admin_console_exposed` without login → private `high`, public `critical`. A TLS port whose grade is `?` produces no `tls_*` finding; an HTTP service whose root failed produces no `http_*` finding.

- [ ] **Step 1: Write the failing rule-table test** (`tests/unit/network/test_rules.py`)

```python
import pytest

from app.network.rules import RULES, TITLES, rule_id

TABLE = [  # name, category, cwe, (loopback, private, public)
    ("db_port_exposed", "exposure", "CWE-1327", ("info", "high", "critical")),
    ("datastore_no_auth", "exposure", "CWE-306", ("low", "critical", "critical")),
    ("container_api_exposed", "exposure", "CWE-306", ("low", "critical", "critical")),
    ("remote_debugger_exposed", "exposure", "CWE-489", ("low", "critical", "critical")),
    ("admin_console_exposed", "exposure", "CWE-1327", ("info", "medium", "high")),
    ("debug_endpoint_exposed", "exposure", "CWE-215", ("info", "high", "high")),
    ("secret_file_exposed", "exposure", "CWE-538", ("low", "critical", "critical")),
    ("source_repo_exposed", "exposure", "CWE-527", ("info", "high", "high")),
    ("backup_file_exposed", "exposure", "CWE-530", ("low", "critical", "critical")),
    ("metrics_exposed", "exposure", "CWE-200", ("info", "medium", "medium")),
    ("directory_listing", "exposure", "CWE-548", ("info", "medium", "medium")),
    ("remote_access_exposed", "exposure", "CWE-1327", ("info", "medium", "high")),
    ("local_ai_exposed", "exposure", "CWE-306", ("info", "medium", "high")),
    ("infra_port_exposed", "exposure", "CWE-1327", ("info", "medium", "high")),
    ("listener_all_interfaces", "exposure", "CWE-1327", (None, "low", None)),
    ("listeners_loopback", "exposure", None, ("info", None, None)),
    ("version_disclosed", "exposure", "CWE-200", ("info", "info", "low")),
    ("telnet_exposed", "protocols", "CWE-319", ("info", "high", "critical")),
    ("ftp_plaintext", "protocols", "CWE-319", ("info", "high", "high")),
    ("smtp_no_starttls", "protocols", "CWE-319", ("info", "medium", "medium")),
    ("mail_plaintext", "protocols", "CWE-319", ("info", "medium", "medium")),
    ("db_no_tls", "protocols", "CWE-319", ("info", "medium", "high")),
    ("http_login_plaintext", "protocols", "CWE-319", ("info", "high", "high")),
    ("http_no_https_redirect", "protocols", "CWE-319", (None, "low", "low")),
    ("hsts_missing", "protocols", "CWE-319", (None, None, "low")),
    ("tls_legacy_protocol", "protocols", "CWE-757", ("info", "medium", "medium")),
    ("tls_weak_cipher", "protocols", "CWE-327", ("low", "high", "high")),
    ("tls_no_forward_secrecy", "protocols", "CWE-327", ("info", "low", "low")),
    ("tls_cert_expired", "protocols", "CWE-298", ("info", "medium", "high")),
    ("tls_cert_expiring", "protocols", "CWE-298", ("info", "low", "medium")),
    ("tls_cert_self_signed", "protocols", "CWE-295", ("info", "low", "medium")),
    ("tls_cert_untrusted", "protocols", "CWE-295", ("info", "low", "medium")),
    ("tls_hostname_mismatch", "protocols", "CWE-297", ("info", "medium", "medium")),
    ("tls_weak_key", "protocols", "CWE-326", ("info", "medium", "medium")),
    ("tls_sha1_signature", "protocols", "CWE-328", ("info", "medium", "medium")),
    ("api_docs_public", "api_auth", "CWE-200", ("info", "low", "medium")),
    ("graphql_explorer_public", "api_auth", "CWE-200", ("info", "low", "medium")),
    ("admin_api_unauth", "api_auth", "CWE-306", ("low", "high", "high")),
    ("no_rate_limit_observed", "rate_limit", "CWE-307", ("low", "medium", "medium")),
    ("rate_limit_present", "rate_limit", "CWE-307", ("info", "info", "info")),
]


def test_forty_rules_exactly_as_the_spec_table():
    assert len(RULES) == 40 == len(TABLE) and set(TITLES) == set(RULES)
    assert [(r.name, r.category, r.cwe, r.severity) for r in RULES.values()] == TABLE
    assert rule_id("datastore_no_auth") == "vibescan.net.datastore_no_auth"
    assert all(r.category != "dos" for r in RULES.values())


@pytest.mark.parametrize("name", [row[0] for row in TABLE])
def test_every_rule_has_a_why_and_a_fix(name):
    from app.network.mapper import render_remediation
    text = render_remediation(name, {"host": "nas.local", "port": "6379", "service": "redis", "keys": "JWT_SECRET"})
    why, _, fix = text.partition("\n\n")
    assert why.strip() and fix.strip() and "{" not in text
```

- [ ] **Step 2: Write the failing mapper tests** (`tests/unit/network/test_mapper.py`)

```python
from app.network.mapper import MapContext, map_rate_limit, map_target
from app.network.observations import HttpObs, HttpPath, Listener, PortObs, RateLimitObs, TargetObs, TlsObs


def target(*ports, listeners=()):
    return TargetObs("192.168.1.20", "nas.local", {p.port: p for p in ports}, True, list(listeners))


def ctx(scope="private", this_machine=False):
    return MapContext("nas.local", "nas.local", scope, this_machine)


def by_rule(drafts):
    return {d.rule_id.removeprefix("vibescan.net."): d for d in drafts}


def redis_open():
    return PortObs(6379, 6379, "open", service="redis", facts={"redis": "pong"})


def test_scope_columns_and_the_stronger_rule_wins():
    for scope, sev in (("loopback", "low"), ("private", "critical"), ("public", "critical")):
        got = by_rule(map_target(target(redis_open()), ctx(scope)))
        assert set(got) == {"datastore_no_auth"} and got["datastore_no_auth"].severity == sev
    pg = by_rule(map_target(target(PortObs(5432, 5432, "open", service="postgres", facts={"pg_ssl": "N"})), ctx()))
    assert (pg["db_port_exposed"].severity, pg["db_port_exposed"].confidence) == ("high", "high")
    assert pg["db_no_tls"].severity == "medium"


def test_draft_shape_subject_and_no_secret_values():
    env = HttpPath("/.env", "GET", 200, "exposed", "<1k", None, "dotenv", {"keys": 3, "key_names": ["JWT_SECRET"]})
    http = HttpObs("http", 200, None, None, False, "Shop", False, None, None, [env], None)
    d = by_rule(map_target(target(PortObs(8080, 8080, "open", service="http", http=http)), ctx()))["secret_file_exposed"]
    assert (d.source_tool, d.file, d.line_start, d.context, d.category) == ("network", None, None, [], "exposure")
    assert d.evidence["subject"] == "nas.local:8080/.env" and d.evidence["location"] == "nas.local:8080/.env"
    assert "JWT_SECRET" in d.remediation and "fake" not in repr(d) and len(d.snippet) <= 200


def test_subjects_survive_an_address_change_of_the_same_target():
    a = map_target(target(redis_open()), ctx())
    moved = TargetObs("192.168.1.99", "nas.local", {6379: redis_open()})
    assert [d.evidence["subject"] for d in a] == [d.evidence["subject"] for d in map_target(moved, ctx())]


def test_variants():
    sm = PortObs(25, 25, "open", service="smtp", facts={"starttls": False, "auth_clear": True})
    ftp_tls = PortObs(21, 21, "open", service="ftp", facts={"auth_tls": True})
    got = by_rule(map_target(target(sm, ftp_tls), ctx()))
    assert (got["smtp_no_starttls"].severity, got["ftp_plaintext"].severity) == ("high", "low")
    env = HttpPath("/actuator/env", "GET", 200, "exposed", "<1k", None, "actuator_env")
    http = HttpObs("http", 200, None, None, False, None, False, None, None, [env], None)
    port = PortObs(8080, 8080, "open", service="http", http=http)
    assert by_rule(map_target(target(port), ctx()))["debug_endpoint_exposed"].severity == "critical"
    assert by_rule(map_target(target(port), ctx("loopback")))["debug_endpoint_exposed"].severity == "info"


def test_this_computer_uses_the_bind_and_consolidates_loopback_listeners():
    lis = [Listener("127.0.0.1", 8000, 1, "python", "loopback", "VibeScan"),
           Listener("127.0.0.1", 11434, 2, "ollama", "loopback", "Ollama (VibeScan's local AI)"),
           Listener("0.0.0.0", 5000, 3, "node", "exposed")]
    ports = [PortObs(8000, 8000, "open", bind="loopback"), PortObs(11434, 11434, "open", bind="loopback"),
             PortObs(5000, 5000, "open", bind="exposed", process="node")]
    got = map_target(TargetObs("127.0.0.1", "This computer", {p.port: p for p in ports}, True, lis),
                     MapContext("this_machine", None, "loopback", True))
    rules = sorted(d.rule_id for d in got)
    assert rules == ["vibescan.net.listener_all_interfaces", "vibescan.net.listeners_loopback"]
    loop = next(d for d in got if d.rule_id.endswith("listeners_loopback"))
    assert loop.severity == "info" and "VibeScan" in loop.snippet and loop.evidence["subject"] == "this_machine:0#loopback"
    assert next(d for d in got if d.rule_id.endswith("all_interfaces")).severity == "low"


def test_sni_failure_produces_no_tls_or_plaintext_finding():
    bad = TlsObs("?", dict.fromkeys(("tls1_3", "tls1_2", "tls1_1", "tls1_0"), "not_tested"), {}, {}, None,
                 "handshake_failed", False)
    assert map_target(target(PortObs(443, 443, "open", service="https", tls=bad)), ctx("loopback")) == []


def test_rate_limit_outcomes():
    rl = RateLimitObs("192.168.1.20", 80, "http", "/login", "not_observed", 20, [200] * 20, None, [], None)
    (d,) = map_rate_limit(rl, ctx())
    assert (d.rule_id, d.severity, d.confidence) == ("vibescan.net.no_rate_limit_observed", "medium", "low")
    assert "VibeScan never tries passwords" in d.title + d.remediation
    lim = RateLimitObs("192.168.1.20", 80, "http", "/login", "limited", 6, [200] * 5 + [429], 6, ["retry-after"], None)
    assert map_rate_limit(lim, ctx())[0].rule_id == "vibescan.net.rate_limit_present"
    stopped = RateLimitObs("192.168.1.20", 80, "http", "/login", "stopped", 3, [200, 200, 500], None, [], "server_errors")
    assert map_rate_limit(stopped, ctx()) == []
```

Also: `test_long_subjects_are_capped_with_a_hash_tail` (a 400-char path → `len(subject) == 300`, it ends with `"#"` + 16 hex, two paths differing only after char 283 give different subjects, a 250-char path is kept verbatim); `test_expiring_soon_raises_to_medium` (days_left 7 → private `medium`, 20 → `low`), `test_version_disclosed_from_banner_and_server_header` (`OpenSSH 9.6` → `info` private, `low` public; `Server: nginx` without a digit → none), `test_hsts_only_on_public_https`.

- [ ] **Step 3: Run to verify they fail** — `cd backend && uv run pytest -q tests/unit/network/test_rules.py tests/unit/network/test_mapper.py` → FAIL (missing modules).
- [ ] **Step 4: Implement** `rules.py`, `mapper.py` and the 40 templates (Windows-first commands, e.g. `--host 127.0.0.1`, Windows Defender Firewall notes; the `no_rate_limit_observed` fix paragraph names slowapi, express-rate-limit and django-axes; its why paragraph carries the spec §6.6 sentence ending "VibeScan never tries passwords").
- [ ] **Step 5: Run them and the gates** — PASS, all clean.
- [ ] **Step 6: Commit** — `feat(network): forty read-only rules mapped to findings with remediation`

---

### Task M5-B12: The `network_scan` job, summary, carry-forward and plugin

**Files:**
- Create: `backend/app/network/summary.py`, `backend/app/network/carry.py`, `backend/app/network/job.py`, `backend/app/network/plugin.py`
- Modify: `backend/tests/network_helpers.py` (append `job_context`, `seed_network_scan`, `wait_done`)
- Test: `backend/tests/unit/network/test_summary.py`, `test_carry.py`, `test_job.py`, `test_plugin.py`

**Interfaces:**
- Consumes: `kinds.register_scan_kind`, `hooks.JobContext`; `ScanEvents` (`log`, `band`, `findings`, `diagnostic`, `done`, `egress`); `persist_subject_drafts`; `compute_summary`; `match_previous`, `CARRY_STATUSES`, `OPEN_STATUSES`; `NETWORK_REASON_CODES`; `netpolicy.network_switch`, `EgressDenied`; `cancel.SHUTDOWN`; `read_settings`; every earlier M5 module.
- Produces (`summary.py`): `PHASES: tuple[tuple[str, int, int], ...] = (("net_resolve", 0, 3), ("net_listeners", 3, 6), ("net_ports", 6, 40), ("net_services", 40, 55), ("net_http", 55, 75), ("net_tls", 75, 90), ("net_ratelimit", 90, 95), ("summary", 95, 99))`; `NETWORK_JSON_MAX = 256 * 1024`; `network_coverage(results: Mapping[str, PhaseResult], obs: ScanObs, probes: Probes) -> tuple[dict[str, str], dict[str, str]]` (spec §9.5; `dos` always `("n/a", "not_applicable")`; every reason in `NETWORK_REASON_CODES`); `network_counts(obs: ScanObs) -> dict` (`{targets, open_ports, services, http_services, tls_ports, worst_tls_grade, exposed_consoles}`); `network_document(plan, obs, totals: EgressTotals, timings: dict[str, float], local_tls) -> dict` (spec §9.7 minus `finding_fps`; closed/filtered ports only counted unless custom; cut per target with `truncated: true` above `NETWORK_JSON_MAX`); `result_shape(summary: Mapping) -> dict | None`; `public_target(target: Mapping) -> dict` (plan decision 14).
- Produces (`carry.py`): `previous_scan_id(s: Session, scan_id: str, target_key: str) -> str | None` (latest other `done` scan with `kind == "network"` and that `target_key`, by `finished_at` desc); `apply(s: Session, scan_id: str, now: datetime, coverage: Mapping[str, str], probed: Mapping[str, Collection[int]]) -> dict` — `{"previous_scan_id", "carried", "resolved"}`; exact `match_previous` pairs copy `status`/`status_changed_at` for `CARRY_STATUSES`; an unmatched old `open`/`confirmed` row gets `resolved_at = now` only when its category is `ran` and its `evidence.port` is in `probed[RULES[name].phase]`. Attribute changes only; the caller commits.
- Produces (`job.py`): `NET_INTERRUPTED_TEXT`; `STOPPED_TEXT = "Stopped by you"`; `KILLED_TEXT = "Network checks were turned off"`; `OFF_TEXT = "Network checks are turned off in Settings"`; `TARGET_CHANGED_TEXT = "The address of {host} moved from {old} to {new}; check it again"`; `async run_network_scan(key: str, ctx: JobContext) -> None`.
- Produces (`plugin.py`): `register() -> None` — `register_scan_kind("network", validate_payload=gate.validate_payload, start_job=job.run_network_scan, result_shape=summary.result_shape, public_target=summary.public_target)`; idempotent.
- Job sequence: (1) conditional `UPDATE scans SET status='running', started_at=now WHERE id=:key AND status='queued'` (R86) — no row → return; (2) `network_switch` off → `failed`, `OFF_TEXT` (hard off: "Network checks are turned off on this computer"); (3) `build_plan`, re-resolving a host name whose `resolved_at` is older than `PIN_MAX_AGE_S` (scope change → `failed`, `TARGET_CHANGED_TEXT`, error code text `target_changed`; same scope, new address → used, info event); (4) `async with open_transport(key, scope=…, ports=…, cancel=ctx.cancel, sink=events.egress)` run each enabled phase in `PHASES` order: one plain `info` event at its start (`"Checking ports on 127.0.0.1"`), `ledger.phase = phase`, progress through `events.band(lo, hi).at(fraction)`, one result event at its end (`"Ports: 7 open, 48 closed, 2 filtered · 84 connections · limit 400"`); `EgressDenied` `wall_exceeded` → warn "Time limit reached; the remaining checks were skipped" and later phases recorded `partial`/`time_limit`; `cap_reached` → warn "Connection limit reached; the remaining checks were skipped"; (5) after the session: `ctx.cancel.is_set()` → finish as cancelled; else map → `persist_subject_drafts(sf, key, drafts, check=…)` → `events.findings(result.inserted)` → in one session `carry.apply` + `compute_summary(rows, coverage)` + `summary.update(coverage_reasons=…, carry=…, network=network_counts(obs))` + `network_json` + `diagnostics_json["network"] = {"egress": totals, "timings": …, "local_tls": …}` → commit → `events.done(f"Network check finished: {n} issues on {label}")`.
- Endings: `EgressDenied` `cancelled` or a set token with reason `None` → delete the scan's findings, `status="cancelled"`, `finished_at`, warn event `STOPPED_TEXT`; `killed` → same with `KILLED_TEXT`; token reason `SHUTDOWN` → delete findings, `status="failed"`, `error_text=NET_INTERRUPTED_TEXT`, error event; any other exception propagates (the runner's `owns_scan` crash path writes `CRASHED_TEXT` + `CHECK_AGAIN_HINT`).

Helpers appended to `tests/network_helpers.py`: `loopback_target(slots: Mapping[int, int], *, host="127.0.0.1", probes: dict | None = None) -> dict` (a `target_json` for scope `loopback`); `seed_network_scan(sf, target: dict, *, status="queued") -> str` (`seed_scan(sf, None, status=status, grade=None, kind="network", target=target)`); `job_context(sf, settings, key, *, cancel=None) -> JobContext` (kind `network_scan`). Job tests set `settings.network_test_slots` with `monkeypatch.setattr(settings, "network_test_slots", box.slots_env())`.

- [ ] **Step 1: Write the failing job tests** (`tests/unit/network/test_job.py`)

```python
import asyncio
import json
import time

from sqlalchemy import select

from app import netpolicy
from app.db.models import Finding, Scan, ScanEvent
from app.jobs.cancel import SHUTDOWN, CancelToken
from app.network.job import KILLED_TEXT, NET_INTERRUPTED_TEXT, STOPPED_TEXT, run_network_scan
from tests.fakes import netbox as fk
from tests.network_helpers import job_context, loopback_target, seed_network_scan


async def start(sf, settings, monkeypatch, box, **target_kw):
    monkeypatch.setattr(settings, "network_test_slots", box.slots_env())
    key = seed_network_scan(sf, loopback_target(box.slots(), **target_kw))
    token = CancelToken()
    return key, token, asyncio.create_task(run_network_scan(key, job_context(sf, settings, key, cancel=token)))


def row(sf, key):
    with sf() as s:
        scan = s.get(Scan, key)
        events = s.scalars(select(ScanEvent).where(ScanEvent.scan_id == key).order_by(ScanEvent.id)).all()
        findings = s.scalars(select(Finding).where(Finding.scan_id == key)).all()
        return scan, events, findings


async def test_a_small_box_runs_end_to_end(session_factory, settings, monkeypatch, netbox, pki):
    netbox.add(fk.redis(), plan_port=6379)
    netbox.add(fk.http_app(), plan_port=8080)
    netbox.add(fk.tls_http(pki.expired_self_signed), plan_port=443)
    key, _, task = await start(session_factory, settings, monkeypatch, netbox)
    await asyncio.wait_for(task, 60)
    scan, events, findings = row(session_factory, key)
    assert (scan.status, scan.progress_pct, scan.phase) == ("done", 100, "done")
    plain = [e.phase for e in events if e.type is None]
    assert plain.index("net_ports") < plain.index("net_services") < plain.index("net_http") < plain.index("net_tls")
    pcts = [e.progress_pct for e in events if e.progress_pct is not None]
    assert pcts == sorted(pcts) and pcts.count(100) == 1
    assert {f.source_tool for f in findings} == {"network"} and {f.file for f in findings} == {None}
    subjects = [json.loads(f.evidence_json)["subject"] for f in findings]
    assert len(subjects) == len(set(subjects))
    summary, doc = json.loads(scan.summary_json), json.loads(scan.network_json)
    assert summary["coverage"]["dos"] == "n/a" and summary["coverage_reasons"]["dos"] == "not_applicable"
    assert summary["network"]["open_ports"] == 3 and summary["network"]["worst_tls_grade"] == "F"
    assert doc["egress"]["rows"] == doc["egress"]["connections"] + doc["egress"]["dns_lookups"]
    assert len([e for e in events if e.type == "egress"]) == doc["egress"]["rows"]


async def test_cancel_mid_services_closes_every_socket_within_two_seconds(session_factory, settings, monkeypatch, netbox):
    quiet = [netbox.add(fk.silent(), plan_port=p) for p in (21, 22, 25, 110, 143)]
    key, token, task = await start(session_factory, settings, monkeypatch, netbox)
    while not any(q.open_now for q in quiet):
        await asyncio.sleep(0.02)
    t0 = time.monotonic()
    token.set()
    await asyncio.wait_for(task, 2.0)
    await asyncio.sleep(0.1)
    assert time.monotonic() - t0 < 2.0 and sum(q.open_now for q in quiet) == 0
    scan, events, findings = row(session_factory, key)
    assert (scan.status, findings, events[-1].message) == ("cancelled", [], STOPPED_TEXT)


async def test_kill_switch_and_shutdown(session_factory, settings, monkeypatch, netbox):
    netbox.add(fk.silent(), plan_port=22)
    key, token, task = await start(session_factory, settings, monkeypatch, netbox)
    await asyncio.sleep(0.3)
    netpolicy.kill_all("disabled", kind="network")
    await asyncio.wait_for(task, 2.0)
    assert row(session_factory, key)[1][-1].message == KILLED_TEXT
    key, token, task = await start(session_factory, settings, monkeypatch, netbox)
    await asyncio.sleep(0.3)
    token.set(SHUTDOWN)
    await asyncio.wait_for(task, 2.0)
    scan = row(session_factory, key)[0]
    assert (scan.status, scan.error_text) == ("failed", NET_INTERRUPTED_TEXT)
```

Also in `test_job.py`: `test_a_scan_cancelled_while_queued_is_left_alone` (status `cancelled` before the job → unchanged, no events); `test_network_turned_off_at_job_start` (stored `network_enabled` false → `failed`, error "Network checks are turned off in Settings"); `test_time_limit_finishes_with_partial_coverage` (`NETWORK_CAPS["loopback"]` replaced with `wall_s=1.0`, five `silent()` speaks-first ports → `done`, a warn event "Time limit reached; the remaining checks were skipped", coverage `protocols == "partial"` with reason `time_limit`); `test_nothing_answering_is_not_graded` (`transport.OPEN_CONNECTION` raising `TimeoutError` on a private-scope target `10.0.0.5` → every category but dos `skipped` / `target_unreachable`, `summary["incomplete"] is True`, `grade is None`); `test_a_stale_pin_is_resolved_again` (`resolved_at` 16 min old, resolver table now `nas.test → 203.0.113.9` for a target pinned private → `failed` with `TARGET_CHANGED_TEXT` filled; same scope, new address → `done` and an info event naming both addresses).

`test_carry.py` (real job runs, same target key): first scan; set its `version_disclosed` row to `false_positive`; second scan carries it (`summary["carry"]["carried"] == 1`); stop the Redis fake (`netbox.stop`) and run a third: the second scan's `datastore_no_auth` row has `resolved_at` set; a fourth run with `probes.tls = False` leaves the previous `tls_cert_expired` row unresolved (`net_tls` did not probe it). `test_summary.py`: `network_coverage` for every row of spec §9.5 (hand-built `PhaseResult`s), `public_target` drops `ips`/`probes`/`custom_ports`/`resolved_at` and adds `rate_limit`, `result_shape({}) is None`, `network_document` of 10 targets × 60 ports with long banners stays ≤ 256 KiB with `truncated: true`. `test_job.py` also: `test_long_paths_persist_under_the_subject_limit` (an `http_routes` fake exposing a 400-char `/.env…` path → the job ends `done` and every stored `evidence.subject` is ≤ 300 chars; `persist_subject_drafts` raised nothing). `test_plugin.py`: after `register()`, `kinds.scan_kind("network").job_kind == "network_scan"`, `hooks.owns_scan("network_scan")`, and registering twice keeps one entry.

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest -q tests/unit/network/test_summary.py tests/unit/network/test_carry.py tests/unit/network/test_job.py tests/unit/network/test_plugin.py` → FAIL (missing modules).
- [ ] **Step 3: Implement** the four modules and the helpers per Interfaces; database work in `asyncio.to_thread`.

Windows: closing a Proactor transport that has a pending overlapped read completes the read with `ConnectionAbortedError` (WinError 1236) rather than EOF — the phases treat it like a reset; the 2 s cancel bound is twice the poll budget, never tighter.

- [ ] **Step 4: Run them and the gates** — PASS, all clean.
- [ ] **Step 5: Commit** — `feat(network): network_scan job with summary, carry-forward and plugin registration`
- [ ] **Step 6: Mid-lane backend dispatch (R92, once, ≈ 20 billable minutes)** — after this task is merged: `git remote get-url origin` (personal remote), `git push origin feat/m5-lane`, `gh workflow run ci.yml --ref feat/m5-lane -f scope=backend`, `gh run watch <id> --exit-status`. Expected: backend ubuntu + windows `success`. A Windows failure is fixed in the owning task's files with a test first before wave 8 starts; no second mid-lane dispatch (the next proof is M5-F06).

---

### Task M5-B13: Network API — policy, this computer, allow-list, results and the egress list

**Files:**
- Create: `backend/app/api/network.py`
- Test: `backend/tests/integration/test_network_api.py`

**Interfaces:**
- Consumes: `deps.SessionFactoryDep`, `SettingsDep`; `ApiError`; `read_settings`, `write_settings`; `ATTESTATION_TEXTS["network"]`; `netpolicy.check_target`, `network_switch`, `NETWORK_CAPS`; M5 `gate.parse_host`/`normalise`/`refusal`, `api_models.AllowlistIn`, `ports.PORT_PLAN`/`NEVER_SEND_PORTS`, `local.local_view`/`self_summary`, `tls_check.local_tls`, `summary.public_target`. Included by the foundation's `OPTIONAL_ROUTER_MODULES` (`app.api.network`, attribute `router`).
- Produces: `router = APIRouter(tags=["network"])` with full paths; `ALLOWLIST_MAX = 50`; `EGRESS_PAGE_MAX = 1000`.
  - `GET /api/network/policy` → `{"enabled": bool, "hard_off": bool, "wording": {"version", "explanation", "statement", "public_text"}, "allowlist": [str], "caps": {scope: {"concurrency", "connections", "http", "tls", "wall_s"}}, "ports": [{"port", "service", "family"}] (57, plan order), "never_send_ports": [sorted], "local_tls": {"legacy_versions", "weak_ciphers"}}` (`local_tls()` in a thread; it builds contexts only, no connection).
  - `GET /api/network/self` → `self_summary(local_view(settings))` (thread; no egress).
  - `POST /api/network/allowlist` body `AllowlistIn` → `200 {"allowlist": [...]}` (sorted, deduplicated); `confirm` not true → `422 confirmation_required` ("Confirm that this server is yours", "Tick the box to add it"); `parse_host` errors as they are; `check_target` refusals via `gate.refusal`; scopes `loopback`/`private` → plan decision 13; a 51st entry → `409 conflict` ("The list is full (50 servers)", "Remove a server you no longer check"). Written only through `write_settings(sf, {"network_allowlist": [...]})`.
  - `DELETE /api/network/allowlist/{host}` → `200 {"allowlist": [...]}`; not listed → `404 not_found` ("That server is not on the list", "Reload the page").
  - `GET /api/scans/{scan_id}/network` → `network_json` + `{"attestation": {"text_version", "created_at", "scope", "confirmed_public"}}` (scope from `target_json`) + per port `"finding_ids": [int]` (this scan's findings whose `evidence.ip`/`evidence.port` match, id order); `404 not_found`; `409 not_a_network_scan` ("This scan is not a network check", "Open its results page instead") when `kind != "network"`; a running scan with `network_json == "{}"` → `{"version": 1, "targets": [], "attestation": …}`.
  - `GET /api/scans/{scan_id}/egress?offset=0&limit=200` → `{"total": int, "items": [{"ts", "address", "phase", "level", "message"}]}`, oldest first; `limit` 1..`EGRESS_PAGE_MAX` (`422 validation_error` above); `404 not_found`.

- [ ] **Step 1: Write the failing tests** (`tests/integration/test_network_api.py`; the resolver table comes from `tests.unit.network.conftest`, imported explicitly as fixtures)

```python
from sqlalchemy import func, select

from app.db.models import Attestation, Scan, ScanEvent
from tests.network_helpers import seed_network_scan
from tests.seed import seed_scan
from tests.unit.network.conftest import resolver  # noqa: F401

H = {"X-VibeScan": "1"}
ATT = {"owned": True, "text_version": "net-v1", "retyped": "nas.local", "confirmed_public": False}
BODY = {"kind": "network", "target": {"mode": "host", "host": "nas.local"}, "attestation": ATT}


def test_policy_shape(client):
    p = client.get("/api/network/policy").json()
    assert (p["enabled"], p["hard_off"], p["wording"]["version"]) == (True, False, "net-v1")
    assert p["caps"]["public"] == {"concurrency": 4, "connections": 250, "http": 100, "tls": 24, "wall_s": 180.0}
    assert len(p["ports"]) == 57 and p["never_send_ports"] == [102, 502, 515, 631, 5678, 9100, 20000, 47808]


def test_allowlist_add_refuse_and_remove(client):
    add = lambda host, confirm=True: client.post("/api/network/allowlist", json={"host": host, "confirm": confirm}, headers=H)
    assert add("VPS.example.net.").json() == {"allowlist": ["vps.example.net"]}
    assert add("vps.example.net").json() == {"allowlist": ["vps.example.net"]}
    assert add("other.example.net", False).json()["error"]["code"] == "confirmation_required"
    assert add("google.com").json()["error"]["code"] == "third_party_target"
    r = add("10.0.0.5")
    assert (r.status_code, r.json()["error"]["message"]) == (422, "Only internet addresses need to be on this list")
    assert client.delete("/api/network/allowlist/vps.example.net", headers=H).json() == {"allowlist": []}
    assert client.delete("/api/network/allowlist/vps.example.net", headers=H).status_code == 404


def test_create_a_network_scan_through_the_api(client, session_factory, resolver):
    resolver["nas.local"] = ["192.168.1.20"]
    client.patch("/api/settings", json={"network_enabled": True}, headers=H)
    r = client.post("/api/scans", json=BODY, headers=H)
    assert r.status_code == 202
    scan = client.get(f"/api/scans/{r.json()['scan_id']}").json()
    assert (scan["kind"], scan["mode"], scan["display_name"], scan["project_id"]) == ("network", "network", "nas.local", None)
    assert "ips" not in scan["target"] and scan["target"]["rate_limit"] is False
    with session_factory() as s:
        a = s.scalars(select(Attestation)).one()
        assert (a.target, a.retyped, a.confirmed_public, a.text_version) == ("nas.local", True, False, "net-v1")
        assert s.scalar(select(func.count()).select_from(ScanEvent).where(ScanEvent.type == "egress")) >= 1


def test_results_and_egress_endpoints(client, session_factory):
    code = seed_scan(session_factory, None)
    net = seed_network_scan(session_factory, {"label": "nas.local", "target_key": "nas.local", "scope": "private"})
    assert client.get(f"/api/scans/{code}/network").json()["error"]["code"] == "not_a_network_scan"
    assert client.get("/api/scans/nope/network").status_code == 404
    body = client.get(f"/api/scans/{net}/network").json()
    assert body["targets"] == [] and body["attestation"]["scope"] == "private"
    assert client.get(f"/api/scans/{net}/egress?limit=1001").status_code == 422
    assert client.get(f"/api/scans/{net}/egress").json() == {"total": 0, "items": []}
```

Also: `test_every_create_error_has_its_envelope` (parametrised over the B05 table through `POST /api/scans`; each answer has `error.code`, a non-empty `message` and `hint`, and no `Scan` or `Attestation` row is left); `test_cross_site_post_is_refused` (`Sec-Fetch-Site: cross-site` → 403 from the existing middleware); `test_turning_network_off_refuses_new_checks` (`PATCH /api/settings {"network_enabled": false}` → `POST /api/scans` 403 `network_disabled`, `policy.enabled is False`); `test_egress_paging` (seed 5 egress rows via `ScanEvents(sf, id).egress(...)`; `offset=2&limit=2` → items 3–4, `total == 5`).

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest -q tests/integration/test_network_api.py` → FAIL (404s: router missing).
- [ ] **Step 3: Implement `app/api/network.py`** per Interfaces (blocking work in `asyncio.to_thread`; no import of `transport`).
- [ ] **Step 4: Run them and the gates** — PASS, all clean.
- [ ] **Step 5: Commit** — `feat(api): network policy, allow-list, results and egress endpoints`

---

### Task M5-B14: Acceptance on the vulnerable box, egress discipline and `smoke_test.py --network`

**Files:**
- Create: `backend/tests/integration/test_network_acceptance.py`, `backend/tests/integration/test_network_lifecycle.py`, `backend/tests/unit/network/test_import_boundary.py`, `backend/tests/integration/test_network_code_scan_offline.py`, `backend/tests/unit/network/test_smoke_network.py`
- Modify: `scripts/smoke_test.py` (append the `--network` block: `run_network_smoke`, `check_network_result` and one registration into the pre-seeded `EXTRA_SMOKES` list; the `--network` flag, argparse and `main` are pre-lane, R91, and are not edited)

**Interfaces:**
- Consumes: everything above; `tests.helpers.wait_for_scan`, `zip_project`, `FIXTURE_PROJECTS`; `VulnerableBox`.
- Produces (`scripts/smoke_test.py`, stdlib only): an entry for `run_network_smoke` appended to `EXTRA_SMOKES` in the shape the pre-lane task defines, under the pre-seeded `--network` flag (off by default; `setup.*` never passes it); `run_network_smoke(base: str, timeout_s: float) -> dict` (fetches `GET /api/attestations/network`, posts `{"kind": "network", "target": {"mode": "this_machine"}, "attestation": {"owned": true, "text_version": <served>, "retyped": null, "confirmed_public": false}}`, polls to a finished status, returns the scan plus its findings); `check_network_result(result: dict, own_port: int) -> list[str]` (problems: status not `done`; no `listeners_loopback` row mentioning `own_port`; any `critical`/`high` finding whose evidence port is `own_port`). Prints `[smoke] network OK` or `[smoke] network FAILED: …`.
- Fixture `box_slots(monkeypatch)` in the acceptance file: starts `VulnerableBox`, `monkeypatch.setenv("VIBESCAN_NETWORK_TEST_SLOTS", box.slots_env())`, clears `get_settings`' cache, yields the box (requested **before** `settings`/`app`/`client`).

- [ ] **Step 1: Write the failing acceptance test** (`tests/integration/test_network_acceptance.py`; spec §15.1)

```python
import json

from tests.helpers import wait_for_scan

H = {"X-VibeScan": "1"}
EXPECTED = {"datastore_no_auth", "container_api_exposed", "telnet_exposed", "ftp_plaintext", "smtp_no_starttls",
            "db_no_tls", "secret_file_exposed", "source_repo_exposed", "debug_endpoint_exposed",
            "admin_console_exposed", "api_docs_public", "graphql_explorer_public", "metrics_exposed",
            "tls_cert_expired", "tls_cert_self_signed", "rate_limit_present", "http_login_plaintext"}
SECRETS = ("fake-jwt-secret-value", "fake-db-password")


def start(client):
    body = {"kind": "network", "target": {"mode": "host", "host": "127.0.0.1"},
            "attestation": {"owned": True, "text_version": "net-v1", "retyped": "127.0.0.1", "confirmed_public": False},
            "probes": {"rate_limit": True}}
    r = client.post("/api/scans", json=body, headers=H)
    assert r.status_code == 202
    return wait_for_scan(client, r.json()["scan_id"], timeout_s=60)


def findings(client, sid):
    return client.get(f"/api/scans/{sid}/findings?limit=500").json()["items"]


def test_the_vulnerable_box(box_slots, client):
    scan = start(client)
    assert scan["status"] == "done" and scan["progress_pct"] == 100
    items = findings(client, scan["id"])
    names = {f["rule_id"].removeprefix("vibescan.net.") for f in items}
    assert EXPECTED <= names
    for f in items:
        assert f["source_tool"] == "network" and f["rule_id"].startswith("vibescan.net.") and f["file"] is None
        assert f["evidence"]["location"] and f["remediation"] and f["category"] in {"exposure", "protocols", "api_auth", "rate_limit"}
    assert {f["severity"] for f in items if f["rule_id"].endswith("datastore_no_auth")} == {"low"}  # loopback column
    doc = client.get(f"/api/scans/{scan['id']}/network").json()
    ports = {p["port"]: p for p in doc["targets"][0]["ports"]}
    assert ports[443]["tls"]["grade"] == "F" and ports[6379]["service"] == "redis"
    assert 3306 not in ports and doc["targets"][0]["counts"]["closed"] >= 2
    assert doc["rate_limit"]["outcome"] == "limited"
    stored = json.dumps([items, doc, client.get(f"/api/scans/{scan['id']}").json()])
    assert not any(s in stored for s in SECRETS)
    egress = client.get(f"/api/scans/{scan['id']}/egress?limit=1000").json()
    assert egress["total"] == doc["egress"]["rows"] <= 400
    assert all(i["address"].startswith("127.0.0.1:") for i in egress["items"])
    assert all(svc.violations == [] for svc in box_slots.services())
```

Also in this file: `test_private_column_view_of_the_same_observations` (one scan, two views: run `new_obs`, `run_ports`, `run_services`, `run_http`, `run_tls` on `make_plan(box_slots.slots())` and `map_target(obs.targets["127.0.0.1"], MapContext("127.0.0.1", None, "private", False))` → `datastore_no_auth` `critical`, `telnet_exposed` `high`, `secret_file_exposed` `critical`, `container_api_exposed` `critical`); `test_rescan_carries_and_resolves` (spec §15.1 item 6: `PATCH /api/findings/{id}` the `version_disclosed` row to `false_positive`, rescan → that row is `false_positive` again; `box_slots.stop(box_slots.service(6379))` and rescan → the previous scan's `datastore_no_auth` row has `resolved_at`).

- [ ] **Step 2: Write the lifecycle, boundary, offline and smoke tests**
  - `test_network_lifecycle.py` (real app and worker): `test_cancel_through_the_api_within_two_seconds` (silent fakes on 21/22/25 slots, `POST /api/scans/{id}/cancel` once the phase is `net_services` → `cancelled` within 2 s, no findings); `test_kill_switch_cancels_a_running_check` (`PATCH /api/settings {"network_enabled": false}` → `cancelled`, last event "Network checks were turned off"); `test_a_code_scan_waits_behind_a_network_scan` (`waiting_for == {"kind": "network_scan", "scan_id": …, "display_name": "127.0.0.1"}`, then both `done`); `test_duplicate_target_conflicts` (second POST while the first runs → `409 conflict`).
  - `test_import_boundary.py`: walk `app/network/*.py` with `ast`; only `transport.py` may reference `asyncio.open_connection`, `socket.create_connection`, `socket.socket` or `getaddrinfo`; no module imports `httpx`, `urllib.request`, `requests`; no module outside `app/network/` and `app/api/network.py` imports `app.network.transport`.
  - `test_network_code_scan_offline.py`: a Full code scan of `FIXTURE_PROJECTS / "flask-vibe"` through the API with a poller recording `netpolicy.live_sessions()` every 50 ms → always `[]`; the `no_real_network` guard raised nothing.
  - `test_smoke_network.py`: `run_network_smoke` is registered in `EXTRA_SMOKES` under `network`; `check_network_result` on a hand-built result — ok → `[]`; a `high` finding on the own port → one problem naming it; status `failed` → one problem.
- [ ] **Step 3: Run to verify they fail** — `cd backend && uv run pytest -q tests/integration/test_network_acceptance.py tests/integration/test_network_lifecycle.py tests/unit/network/test_import_boundary.py tests/integration/test_network_code_scan_offline.py tests/unit/network/test_smoke_network.py` → FAIL only where code is missing (`box_slots` fixture, `run_network_smoke`); fix any real defect the acceptance run exposes in the owning M5 module, with a test there first.
- [ ] **Step 4: Implement the smoke block (functions plus the one `EXTRA_SMOKES` registration) and the fixture**; run `uv run python ../scripts/smoke_test.py --network` once on the dev Mac and paste its last line into the commit body.

Windows: the acceptance box binds `127.0.0.1` only (no firewall prompt on the runner); the 60 s bound leaves room for the ~1 s closed-port answers of 3306/27017; the smoke `--network` step is not run in CI (spec backlog).

- [ ] **Step 5: Run everything and the gates** — PASS, all clean.
- [ ] **Step 6: Commit** — `test(network): vulnerable-box acceptance, egress discipline and the --network smoke step`

---

### Task M5-F01: Network models, API calls, copy and providers (frontend core)

CI only: ≤ 3 pushes of `feat/m5-lane-M5-F01`; tests and code in one push; fix every reported problem before the next push.

**Files:**
- Create: `frontend/lib/features/network/network_models.dart`, `network_api.dart`, `network_copy.dart`, `network_providers.dart`, `frontend/test/features/network/network_fixtures.dart`
- Test: `frontend/test/features/network/network_core_test.dart`

**Interfaces:**
- Consumes: `ApiClient.requestJson(String method, String path, {Map<String, String>? query, Object? jsonBody})`, `apiClientProvider`, `escapeControlChars`; harness `apiWith`, `recordingClient`.
- Produces (`network_models.dart`; lenient parsing, missing → defaults, no import of `core/models.dart` beyond `escapeControlChars`): `NetworkPolicy {bool enabled, hardOff; String wordingVersion; List<String> allowlist; Map<String, NetworkCaps> caps; List<PlanPort> ports; List<int> neverSendPorts; bool? legacyTls, weakCiphers}`; `NetworkCaps {int concurrency, connections, http, tls; double wallS}`; `PlanPort {int port; String service, family}`; `NetworkSelf {String label; List<({String ip, String interface})> addresses; int listeners; String? listenersSource}`; `NetworkResult {List<TargetRow> targets; RateLimitInfo? rateLimit; Map<String, int> egress; String? attestedAt; String scope; bool confirmedPublic; bool truncated}`; `TargetRow {String ip, label; bool reachable; int open, closed, filtered; List<PortRow> ports}`; `PortRow {int port; String state, service; String? product, version, banner, bind, process, scheme; HttpInfo? http; TlsInfo? tls; List<int> findingIds}`; `HttpInfo {int? status; String? server, title; List<HttpPathRow> paths}`; `HttpPathRow {String path, method, cls; int? status; String? signature}`; `TlsInfo {String grade; Map<String, String> versions; String? negotiatedVersion, cipher; CertInfo? cert}` with `bool get limited => grade.endsWith('?') && grade.length == 2`; `CertInfo {String? subject, issuer, notAfter; List<String> sans; int? daysLeft; String? key, sigHash; bool selfSigned; bool? trusted, nameOk}`; `RateLimitInfo {String path, outcome; int requests; int? first429At}`; every factory `fromJson(Object? json)`.
- Produces (`network_api.dart`): `extension NetworkApi on ApiClient` — `networkPolicy()` (`GET /api/network/policy`), `networkSelf()` (`GET /api/network/self`), `addAllowedServer(String host)` (`POST /api/network/allowlist` `{"host", "confirm": true}` → `List<String>`), `removeAllowedServer(String host)` (`DELETE /api/network/allowlist/<Uri.encodeComponent(host)>` → `List<String>`), `networkResult(String scanId)` (`GET /api/scans/<id>/network`).
- Produces (`network_copy.dart`, exact strings): `kNetworkStepLabels = {'queued': 'Queued', 'net_resolve': 'Finding the device', 'net_listeners': 'Listening programs', 'net_ports': 'Ports', 'net_services': 'Services', 'net_http': 'Web pages', 'net_tls': 'Encryption', 'net_ratelimit': 'Login rate limit', 'summary': 'Summary', 'done': 'Done'}`; `String? networkCoverageCopy(String code)` (spec §11.4: `probe_off` "turned off for this check", `no_http_service` "no web service answered", `no_login_page` "no login page found", `target_unreachable` "the device did not answer", `cap_reached` "connection limit reached", `time_limit` "time limit reached", `tls_probe_limited` "old TLS versions could not be tested on this computer", `server_errors` "stopped because the server returned errors", `not_applicable` "VibeScan never load-tests a device"; else null); `String scopeLabel(String scope)` (`loopback` → "This computer", `private` → "Local network", `public` → "Internet"); `const kTlsLimitedTooltip = 'old TLS versions could not be tested on this computer'`; `const kAntivirusNote = 'Your antivirus may mention a port scan — that is this check.'`; `const kRateLimitExplain = 'Sends up to 20 page requests to one login page, half a second apart, and stops at the first sign of a limit.'`; `const kNeverSendNote = 'connect only'`; `Map<String, String> kNetworkRuleTitles` (40 entries, the rule name → a short title used by pattern explainers, e.g. `datastore_no_auth` → "Database answers without a password"); `String? hostSyntaxHint(String raw)` (the Dart port of M5-B02's rule order returning `HINT_*` text, or null when acceptable — client-side only, the server stays the judge).
- Produces (`network_providers.dart`): `networkPolicyProvider` (`FutureProvider.autoDispose<NetworkPolicy>`), `networkSelfProvider` (`FutureProvider.autoDispose<NetworkSelf>`), `networkResultProvider` (`FutureProvider.autoDispose.family<NetworkResult, String>`).
- Produces (`network_fixtures.dart`): `kPolicyJson`, `kSelfJson`, `kResultJson` (one target `192.168.1.20`, ports 22 ssh `OpenSSH 9.6`, 6379 redis with `finding_ids [7]`, 443 https with TLS grade `B?` and a certificate, 8080 http with paths `/.env` exposed and `/admin` absent; rate limit `not_observed` 20), and `fakeNetworkScan({String status = 'done', String phase = 'done', String mode = 'host', bool rateLimit = false})` built on the foundation's `fakeScan(kind: 'network', target: …)`.

- [ ] **Step 1: Write the tests** (`network_core_test.dart`): `NetworkResult.fromJson(kResultJson)` → 4 ports, `ports[2].tls!.grade == 'B?'` and `limited`, `ports[1].findingIds == [7]`, `rateLimit!.outcome == 'not_observed'`; a banner `"x‮y"` is shown escaped through the model getter `displayBanner`; `NetworkPolicy.fromJson(const {})` gives `enabled true`, empty lists; `removeAllowedServer('vps.example.net')` hits `/api/network/allowlist/vps.example.net` with method `DELETE` and the `X-VibeScan` header; `networkCoverageCopy` for each of the 9 codes and `null` for `'no_detector'`; `scopeLabel` for the three scopes; `hostSyntaxHint` for `http://x` (URL hint), `nas.local:8080` (port hint), `10.0.0.0/24` (one-device hint), `''` (spelling) and `nas.local` (null); `kNetworkRuleTitles.length == 40`.
- [ ] **Step 2: Write the code** per Interfaces.
- [ ] **Step 3: Commit and push (run 1 of ≤ 3)** — commit `feat(frontend): network models, API calls and copy`; push `feat/m5-lane-M5-F01`; watch the run (`gh run watch … --exit-status`). Expected: format, analyze and test pass; no build step on a task branch. On failure: `gh run view --log-failed`, fix everything in one commit, push again.

---

### Task M5-F02: Targets & ports section and the TLS grade chip

CI only, ≤ 3 pushes of `feat/m5-lane-M5-F02`.

**Files:**
- Create: `frontend/lib/features/network/tls_grade_chip.dart`, `frontend/lib/features/network/targets_ports_section.dart`
- Test: `frontend/test/features/network/targets_ports_section_test.dart`

**Interfaces:**
- Consumes: M5-F01 models, `networkResultProvider`, `scopeLabel`, `kTlsLimitedTooltip`, fixtures; `escapeControlChars`; existing theme tokens and `ErrorCard`.
- Produces: `TlsGradeChip({required String grade})` — label = the grade; colour role A green, B amber, C orange, F red, `?` grey (always with the letter, never colour alone); a two-letter grade ending in `?` wraps the chip in `Tooltip(message: kTlsLimitedTooltip)`; key `tls-chip-<grade>`. `TargetsPortsSection({required String scanId})` — watches `networkResultProvider(scanId)`; header line: scope chip (`scopeLabel`) and "you confirmed ownership <relative time>" when `attestedAt` is set; one card per target (this-computer scans: "This computer — reachable from your network" for exposed binds, "Only this computer" for loopback binds, grouped by `bind`); a table with columns **Port**, **State**, **Service**, **Product / version**, **TLS** (`TlsGradeChip` or "—"), **Issues** (count of `findingIds`); a footer line "<closed> closed · <filtered> filtered"; tapping a row (key `port-row-<port>`) expands it: bind and process, banner (escaped, monospace), HTTP pages found (path, status, class), certificate facts (subject, issuer, expires, key, signature hash, trusted / name match), and "<n> issues on this port — see the list below" (plan decision 16). Every address or URL shows as `SelectableText` in monospace plus an `IconButton` (key `copy-<port>`, tooltip "Copy") that calls `Clipboard.setData`; nothing is a link. Width < 451 px: one card per port (key `port-card-<port>`) instead of the table. Truncated documents show "Some ports were left out of this list to keep it small".

- [ ] **Step 1: Write the tests** — `testWidgets` with `pumpHost` and `networkResultProvider.overrideWith((ref, id) async => NetworkResult.fromJson(kResultJson))`:
  - the table shows rows `22`, `6379`, `443`, `8080`, the header "Local network", and `find.text('OpenSSH 9.6')`;
  - `TlsGradeChip(grade: 'B?')` has a `Tooltip` with `kTlsLimitedTooltip`; chips `A`, `B`, `C`, `F`, `?` each render their letter (one widget test pumping all six);
  - tapping `port-row-8080` shows `/.env` with "exposed" and a `copy-8080` button; tapping it puts `192.168.1.20:8080` on the clipboard (`tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(SystemChannels.platform, …)` records `Clipboard.setData`);
  - no `Link` widget and no `url_launcher` import under `lib/features/network/` (a file scan in the test, like `ai_placeholder_copy_test.dart`);
  - at 400 px width (`tester.view.physicalSize`) the section shows `port-card-22` and no `DataTable`;
  - a banner containing `‮` is displayed escaped (`find.textContaining('\\u202e')`).
- [ ] **Step 2: Write the code** per Interfaces.
- [ ] **Step 3: Commit and push (run 1 of ≤ 3)** — `feat(frontend): targets and ports section with TLS grade chips`; push `feat/m5-lane-M5-F02`; same CI loop as M5-F01.

---

### Task M5-F03: New scan → Network form

CI only, ≤ 3 pushes of `feat/m5-lane-M5-F03`.

**Files:**
- Create: `frontend/lib/features/network/network_scan_form.dart`
- Test: `frontend/test/features/network/network_scan_form_test.dart`

**Interfaces:**
- Consumes: `AttestationPanel`, `AttestationValue.toJson({confirmedPublic})`, `ApiClient.createKindScan`, `attestationText`, `ApiException {status, code, message, hint}`, `ErrorCard`; M5-F01 `networkSelfProvider`, `networkPolicyProvider`, `hostSyntaxHint`, copy constants; `showAddAllowedServerDialog` from M5-F04 is **not** imported here (waves): the `public_not_allowed` card navigates to `/settings?add_server=<host>` instead.
- Produces: `NetworkScanForm({Map<String, String> query = const {}})` (a `ConsumerStatefulWidget`; `query['host']` pre-fills the host field only, never the checkbox). Layout: (1) two choice cards — **This computer** (key `net-this-machine`, default; sub-line from `networkSelfProvider`: `"<lan ips> · 127.0.0.1 · <n> programs listening"`) and **Another device or server** (key `net-host-mode`) with the host field (key `net-host`, label "IP address or name, e.g. 192.168.1.20 or nas.local", live `hostSyntaxHint` as error text); (2) checks — switches `net-probe-banners` "Service greetings", `net-probe-http` "Web pages and admin tools", `net-probe-tls` "Encryption (TLS)" (on), `net-probe-rate` "Login rate-limit check" (off) with `kRateLimitExplain`; "More ports" disclosure with a chip input (key `net-ports`, ≤ 20 numbers 1..65535; a never-send port's chip shows `kNeverSendNote`); (3) `AttestationPanel(kind: 'network', retypeTarget: host mode ? host : null, onChanged: …)` and the `kAntivirusNote` footnote; (4) **Check this computer** / **Check this device** (key `net-start`), enabled only when `owned` and (host mode) `retypeMatches` and no syntax hint.
- Start: `createKindScan({"kind": "network", "target": …, "attestation": value.toJson(confirmedPublic: …), "probes": {...}, "custom_ports": [...]})` → `context.go('/scans/<id>')`. `409 public_confirmation_required` → dialog (key `net-public-dialog`) titled "This server is on the internet" with the policy's public text, `{host}` = the typed host, `{ip}` = the text inside the last parentheses of the error message; buttons "Cancel" / "Check my server" (resends with `confirmedPublic: true`). `403 public_not_allowed` → a card with the message, the hint and **Add to allowed servers** (key `net-add-allowed`). `403 network_disabled` → a card with **Open Settings**. Anything else → `ErrorCard` with `message` + `hint`. Nothing is remembered between scans.

- [ ] **Step 1: Write the tests** (fake `ApiClient` from `recordingClient`): Start disabled until `attest-owned` is ticked (this computer), then the POST body equals `{"kind": "network", "target": {"mode": "this_machine"}, "attestation": {"owned": true, "text_version": "net-v1", "retyped": null, "confirmed_public": false}, "probes": {"banners": true, "http": true, "tls": true, "rate_limit": false}, "custom_ports": []}`; host mode with `nas.local` typed and `nas.lan` retyped keeps Start disabled; `http://nas.local` shows the URL hint; a 409 `public_confirmation_required` with message "vps.example.net is a public address (203.0.113.5)" opens `net-public-dialog` containing `203.0.113.5`, and "Check my server" resends with `"confirmed_public": true`; a 403 `public_not_allowed` shows `net-add-allowed`; adding port `9100` shows "connect only"; the sub-line reads "192.168.1.14 · 127.0.0.1 · 9 programs listening" from `kSelfJson`.
- [ ] **Step 2: Write the code** per Interfaces.
- [ ] **Step 3: Commit and push (run 1 of ≤ 3)** — `feat(frontend): network check form with ownership statement and public-server flow`; push `feat/m5-lane-M5-F03`; same CI loop.

---

### Task M5-F04: Settings → Network checks card (replaces the foundation stub)

CI only, ≤ 3 pushes of `feat/m5-lane-M5-F04`.

**Files:**
- Modify (replace whole file): `frontend/lib/features/network/network_settings_card.dart`
- Test: `frontend/test/features/network/network_settings_card_test.dart`

**Interfaces:**
- Consumes: M5-F01 `networkPolicyProvider`, `NetworkApi.addAllowedServer` / `removeAllowedServer`; `GoRouterState` (query `add_server`); the contract's card copy.
- Produces: `NetworkSettingsCard({required bool enabled, required bool busy, required ValueChanged<bool> onChanged})` (constructor kept exactly, R80); `Future<void> showAddAllowedServerDialog(BuildContext context, WidgetRef ref, {String initialHost = ''})`. Content: title "Network checks"; `SwitchListTile` key `settings-network`, title "Allow network checks", subtitle "Lets a network check connect to a device you own, after you confirm it is yours. Code scans never connect anywhere. On by default."; when `policy.hardOff`: the switch is disabled and the subtitle is replaced by "Turned off on this computer by VIBESCAN_NETWORK_OFF"; heading "Allowed servers" with "Public servers you own. A network check of an internet address only runs for servers on this list."; one row per entry with a remove `IconButton` (key `allowlist-remove-<host>`); **Add a server** (key `allowlist-add`) opens the dialog (field key `allowlist-host`, checkbox key `allowlist-confirm` "I own this server, or I have written permission to test it", **Add** enabled only when ticked and the field is non-empty; server errors shown with `message` + `hint` inside the dialog); limits as read-only text "This computer and local network: 8 at a time, up to 400 connections · Internet: 4 at a time, up to 250 connections" (built from `policy.caps`); "Legacy TLS testing on this computer: available" / "not available" / "unknown" (`legacyTls` true / false / null). When the route has `?add_server=<host>` the dialog opens once, pre-filled. When `/api/network/policy` fails or is loading, the card still renders the `settings-network` switch from `enabled`/`busy`/`onChanged` (the env line, list and limits are then replaced by a one-line `ErrorCard` with Retry), so the foundation's `settings_page_test.dart` passes unchanged (R90).

- [ ] **Step 1: Write the tests** — switch title and subtitle exact, `onChanged(false)` called on tap; `hardOff` → switch disabled and the env text; the list shows `vps.example.net` from `kPolicyJson`; remove sends `DELETE /api/network/allowlist/vps.example.net`; the add dialog's **Add** stays disabled until `allowlist-confirm` is ticked, then sends `{"host": "srv.example.org", "confirm": true}`; a `422 invalid_target` answer shows its message in the dialog; the limits line and the legacy line read as above for `kPolicyJson`; with `networkPolicyProvider` throwing, the switch is still present and tappable.
- [ ] **Step 2: Write the code** per Interfaces.
- [ ] **Step 3: Commit and push (run 1 of ≤ 3)** — `feat(frontend): network settings card with the allowed-servers list`. Acceptance (R90): the foundation's tests under `test/features/scan_kinds/**` and `test/features/settings_page_test.dart` pass unchanged in the same run.; push `feat/m5-lane-M5-F04`; same CI loop.

---

### Task M5-F05: The network kind entry (replaces the foundation stub)

CI only, ≤ 3 pushes of `feat/m5-lane-M5-F05`.

**Files:**
- Modify (replace whole file): `frontend/lib/features/network/network_kind.dart`
- Test: `frontend/test/features/network/network_kind_test.dart`

**Interfaces:**
- Consumes: `ScanKindUi`, `KindStep`, `kScanKinds`, `scanKindIcon`, `NonCodeScanView`, `NonCodeResultsShell` (foundation); M5-F01 copy; M5-F02 `TargetsPortsSection`; M5-F03 `NetworkScanForm`.
- Produces: `final ScanKindUi networkKind = ScanKindUi(kind: 'network', label: 'Network', icon: Icons.router_outlined, enabled: true, form: (context, query) => NetworkScanForm(query: query), steps: networkSteps, resultsSections: (context, scan) => [TargetsPortsSection(scanId: scan.id)], coverageCopy: networkCoverageCopy, stateLine: networkStateLine)`; `List<KindStep> networkSteps(ScanSummary scan)` — `queued`, `net_resolve`, `net_listeners` only when `scan.target?['mode'] == 'this_machine'`, `net_ports`, `net_services`, `net_http`, `net_tls`, `net_ratelimit` only when `scan.target?['rate_limit'] == true`, `summary`, `done`, labels from `kNetworkStepLabels`; `String? networkStateLine(ScanSummary scan)` (spec §11.4: done with findings → "Exposed services found — <n> issues on <label>"; done without → "Nothing exposed found — <open> open ports checked; no issues" (never "secure"); done with `summary.incomplete` → "Nothing answered — <label> did not answer on any checked port — it may be off, or a firewall drops connections"; failed → "Check stopped — <error>"; cancelled → "Stopped by you"; running → "Checking <label> — <current step label>"; label and error escaped).

- [ ] **Step 1: Write the tests** — `kScanKinds['network']!.enabled` is true and `scanKindIcon('network') == Icons.router_outlined`; `networkSteps` for a host scan without rate limit → phases `[queued, net_resolve, net_ports, net_services, net_http, net_tls, summary, done]`, with `this_machine` it includes `net_listeners`, with `rate_limit: true` `net_ratelimit`; `networkStateLine` for each row of the table (built with `fakeNetworkScan` and a summary with `network.open_ports`); a `NonCodeScanView` pumped with a running network scan (`phase: 'net_tls'`) shows "Encryption" marked current and "Stop now"; `NewScanPage(initialKind: 'network')` renders `NetworkScanForm`.
- [ ] **Step 2: Write the code** per Interfaces.
- [ ] **Step 3: Commit and push (run 1 of ≤ 3)** — `feat(frontend): register the network scan kind`. Acceptance (R90): the foundation's tests under `test/features/scan_kinds/**` and `test/features/settings_page_test.dart` pass unchanged (they install their own stub kinds / override `networkPolicyProvider`); push `feat/m5-lane-M5-F05`; same CI loop.

---

### Task M5-F06: Lane-end verification — one full run proves Windows (verify only)

**Files:** none (a defect found here is fixed in the owning task's files with a test first, in one commit).

**Interfaces:** Consumes every task above. Produces the evidence that the lane passes every CI job, including `backend (windows-latest)` with its socket and `ssl` behaviour.

- [ ] **Step 1: Check the lane** — every task merged into `feat/m5-lane`; `git diff --stat plan/m3-m5-m6...feat/m5-lane -- backend/static/web .github/workflows backend/pyproject.toml backend/uv.lock backend/app/netpolicy.py backend/app/attest.py backend/app/jobs backend/app/findings backend/app/api/schemas.py frontend/lib/core frontend/lib/features/scan_kinds frontend/lib/features/settings/settings_page.dart` prints nothing.
- [ ] **Step 2: Local gates on the lane** — the backend gates, all clean; `uv run python ../scripts/smoke_test.py --network` ends `[smoke] network OK`.
- [ ] **Step 3: One full dispatch run** — `git remote get-url origin` (personal remote), `git push origin feat/m5-lane`, then `gh workflow run ci.yml --ref feat/m5-lane -f scope=full` and `gh run watch <id> --exit-status`. Expected: backend ubuntu + windows, frontend (format, analyze, test, build web, upload), scripts ×2 and setup-windows all `success`. Record in the lane PR text: the run URL, the billable minutes shown by `gh run view <id>`, and the `tests/unit/network` timing lines of the Windows log.
- [ ] **Step 4: On a Windows-only failure** — read `gh run view <id> --log-failed`, reproduce the cause in the owning task's test (Proactor close semantics, `winerror` codes, OpenSSL reason strings, timer granularity), fix in one commit, and run the second and last full dispatch. A third failure stops the lane: report to the controller with both logs (budget: ≈ 56 of M5's 350 minutes for this task).

---

## Dependency map

| Task | Needs | Why |
|---|---|---|
| M5-B01 Fakes + PKI | — (foundation landed) | every later test talks to these servers |
| M5-B02 Ports, types, models, `parse_host` | — | creates `app/network/` |
| M5-F01 Frontend core | — | JSON shapes are fixed by this plan |
| M5-B03 Transport | B01, B02 | fakes; `NetScanPlan`, `PORT_PLAN` |
| M5-B04 Local view | B02 | `Listener` |
| M5-B11 Rules + mapper | B02 | observation types only |
| M5-B05 Gate + plan | B02, B03, B04 | `parse_host`; `open_transport`/`resolve`; `local_view` |
| M5-B06 Ports phase | B03 | transport, `make_plan` |
| M5-B07 Services phase | B03, B06 | transport; `new_obs`, `run_ports` |
| M5-B08 HTTP phase | B03, B06, B07 | transport; `new_obs`; `sanitise` |
| M5-B09 TLS phase | B03, B06 | transport; `new_obs` |
| M5-F02 Targets & ports | F01 | models, providers, fixtures |
| M5-B10 Rate limit | B08 | `http_request`, `LOGIN_PATHS` |
| M5-F03 Network form | F01 | providers, copy, `hostSyntaxHint` |
| M5-F04 Settings card | F01 | policy provider, API calls |
| M5-B12 Job, summary, carry, plugin | B05–B11 | every phase and the mapper |
| M5-B13 Network API | B04, B05, B09, B12 | `local_view`, gate helpers, `local_tls`, `public_target`; scans created by the plugin |
| M5-F05 Kind entry | F02, F03 | `TargetsPortsSection`, `NetworkScanForm` |
| M5-B14 Acceptance + smoke | B12, B13 | the whole backend |
| M5-F06 Lane-end verify | all | full run, Windows proof |

## WAVES

At most three tasks per wave; tasks in one wave touch disjoint files. A wave starts when every task of the previous one is merged into `feat/m5-lane`. Backend tasks gate locally; frontend tasks gate in CI on their own branch.

- **Wave 1:** M5-B01, M5-B02, M5-F01. Shared files: none (B01 creates `tests/unit/network/__init__.py` and `conftest.py`; B02 creates `app/network/__init__.py`).
- **Wave 2:** M5-B03, M5-B04, M5-B11. Shared files: `tests/unit/network/conftest.py` (B03 appends two fixtures; B04 and B11 do not touch it). B03 creates `tests/network_helpers.py`.
- **Wave 3:** M5-B05, M5-B06, M5-F02. Shared files: none (B05 appends to `gate.py`, which B02 created in wave 1).
- **Wave 4:** M5-B07, M5-B09, M5-F03. Shared files: none.
- **Wave 5:** M5-B08, M5-F04. Shared files: none (B08 imports B07's `sanitise`, which is merged).
- **Wave 6:** M5-B10, M5-F05. Shared files: none.
- **Wave 7:** M5-B12, then its one mid-lane `scope: backend` dispatch on `feat/m5-lane` (R92). Shared files: `tests/network_helpers.py` (appended helpers).
- **Wave 8:** M5-B13. Shared files: none (the router slot already exists in `main.py`, foundation).
- **Wave 9:** M5-B14. Shared files: `scripts/smoke_test.py` (M5's functions and its one `EXTRA_SMOKES` entry; flags and `main` are pre-seeded, R91), `tests/fakes/netbox.py` only if a defect is found.
- **Wave 10:** M5-F06.

Cross-lane shared files (contract "Ownership"; merge-second rebases): `scripts/smoke_test.py` (block-scoped; `EXTRA_SMOKES` entries only). Nothing else M5 edits is shared with M3 or M6.

## WAVES (cap 5)

The owner raised the per-lane cap to 5; this grouping replaces the cap-3 list above when the controller runs five at once. Same rules: the dependency map holds, tasks in one wave touch disjoint files (shared fixtures only appended), a wave starts when the previous one is merged.

- **Wave 1:** M5-B01, M5-B02, M5-F01. Shared files: none (B01 creates `tests/unit/network/__init__.py` and `conftest.py`; B02 creates `app/network/__init__.py`).
- **Wave 2:** M5-B03, M5-B04, M5-B11, M5-F02, M5-F03. Shared files: `tests/unit/network/conftest.py` (B03 appends the `resolver` fixture; the others do not touch it).
- **Wave 3:** M5-B05, M5-B06, M5-F04, M5-F05. Shared files: none (B05 appends to `gate.py` from wave 1; F05 replaces `network_kind.dart`, F04 replaces `network_settings_card.dart`).
- **Wave 4:** M5-B07, M5-B09. Shared files: none.
- **Wave 5:** M5-B08. Shared files: none.
- **Wave 6:** M5-B10. Shared files: none.
- **Wave 7:** M5-B12, then the one mid-lane `scope: backend` dispatch on `feat/m5-lane` (R92). Shared files: `tests/network_helpers.py` (appended helpers).
- **Wave 8:** M5-B13. Shared files: none.
- **Wave 9:** M5-B14. Shared files: `scripts/smoke_test.py` (one `EXTRA_SMOKES` entry, R91).
- **Wave 10:** M5-F06 (lane-end full run).

## Manual acceptance (dev Mac and the Windows PC, after the post-merge bundle rebuild)

Spec §15.2 steps 1–5 as written, with these contract changes: no project is created for a network scan (R64), so step 1's history check is the Recent scans list; step 5's `/api/health` check becomes `GET /api/network/policy` (`enabled: false, hard_off: true` under `VIBESCAN_NETWORK_OFF=1`). Record Defender's behaviour on the Windows PC (no alert / low-severity alert) in the release notes; it does not block the lane.

## Release notes (lane PR text)

- Run setup once more after updating (`uv.lock` changed) — `run` refuses a changed lock (R103).
- `VIBESCAN_NETWORK_OFF=1` now also stops live DNS lookups of email checks: they run on pasted records only, and Settings shows the DNS switch as turned off by it (R106).
- Network checks are on by default; turn them off under Settings → Network checks, or for good with `VIBESCAN_NETWORK_OFF=1`.
- Your antivirus may mention a port scan during a network check — that is this check.

## Conflicts with the contract or foundation (listed, not resolved here)

1. **Waiting-screen connections line** (spec §11.2): `NonCodeScanView` (FN2-06) has no kind slot for it. Plan decision 15 folds it into the phase-end plain events; a `ScanKindUi.waitingExtra` slot would be an amendment.
2. **Issues tap filters the finding list** (spec §11.3): `NonCodeResultsShell` has no filter hook. Plan decision 16.
3. **Spec status-copy labels** (§11.4 "Exposed services found" …) need a label override; `ScanKindUi` offers only `stateLine`, so the label and reason are one line (M5-F05).
4. **Spec items replaced by rulings** (no action, recorded so reviewers do not reopen them): `POST /api/network-scans` → `POST /api/scans` (R60); M5's `attest`/`attest_wording`/`public_confirmed` and `target.retyped` → R56 attestation body; `attestations` 12-column `SET NULL` row → R54/R55 shape with `CASCADE`; `"<target> (network)"` project → none (R64); `persist.py` + `net1:` fingerprints → `persist_subject_drafts` with a 300-char subject (R67, R94); `netpolicy.grant/open_connection/resolve_only/classify_ip/totals` → `egress_session` (keyed by `id(session)`, R97) + M5's `transport.py` (R68); `app/network/third_party.txt` and the PSL dependency → `app/netpolicy_data/*.txt` (R69); the `/api/health` `network` block → `GET /api/network/policy` (R95); M5's own `loopback_only_transport` → the shared `tests/netguard.py` (R100); `--network` flag wiring → pre-seeded `EXTRA_SMOKES` (R91); `INTERRUPTED_TEXT` → `NET_INTERRUPTED_TEXT` (plan decision 11, the code text asks to upload a project).
