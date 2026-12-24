# VibeScan M5 — network module (attested, read-only checks of a host you own)

Date: 2026-11-04. Status: draft for approval. Written from the approved product spec
`docs/superpowers/specs/2026-10-16-vibescan-design.md` (§2 network policy and offline rule, §4
local API hardening, §6, §7, §9 categories 6/7/8/9/11, §11 network module, §14 scoring, §15
`/network`, §17, §18 M5, §19.6, §20, §21), the three binding contracts
(`plans/2026-10-16-00-interface-contract.md`, `plans/2026-10-29-00-design-pass-contract.md`,
`plans/2026-10-30-00-m2-m4-contract.md` R1–R49), `docs/superpowers/BACKLOG.md` and the code on
`main` v0.3.0 (`d1ca880`). The owner skipped the brainstorm; every call below is the author's and
the ones most worth overruling are listed in §16.

M5 is built **in parallel with M3** (route intelligence; owns `jobs/pipeline.py`,
`app/findings/**`, the results Routes section) **and M6** (email module; owns `app/email/**`,
the second outbound exception). A shared **foundation** task runs first (schema v4, scan kinds,
the kind switcher, a results shell for non-code scans, `app/netpolicy.py`). §12 and §13 are
binding for M5 and list exactly what M5 needs from that foundation.

Where this document and the product spec differ, this document says so in place and gives the
reason. The differences, in one list:

| Product spec | This spec | Why |
|---|---|---|
| §7 `POST /api/network-scans` | `POST /api/scans` with `kind: "network"` | one creation path, one validation envelope, one list (owner brief) |
| §11 ~100 ports, concurrency 100 (Win) / 200 (POSIX), public 20 | ~60 curated ports, concurrency **8** (public **4**) | EDR/Defender heuristics flag fast scans; 60 ports × 1.5 s / 8 ≈ 12 s worst case, fast enough |
| §11 "no TLS 1.0/1.1 or single-cipher attempts in v1" | best-effort legacy-version and weak-cipher handshakes, recorded as `unavailable` when the local OpenSSL cannot offer them | owner brief asks for offered versions and weak ciphers; facts only, never a false "pass" |
| §11 has no active rate-limit check | opt-in, ≤ 20 `GET`s to one login-like page, stop at first 429 | owner brief; non-destructive by construction (§6.6) |
| §2 "any host the user types" | any host behind attestation, plus: public hosts must be on a Settings allow-list; hosting-platform and well-known third-party names refused | the gate must stop the obvious mistakes, not only record them |
| §11 attestation stored in `network_json` | `attestations` table row per scan (wording version, text hash, scope, time) | an audit trail that survives a re-summary and is shared with M6 |

## 1. Intent and why

Vibe-coded apps are rarely broken only in their code. The same weekend project usually leaves a
Postgres on `0.0.0.0:5432` with the default password, a Redis without `requirepass`, a Flask
debugger on the LAN, `/.env` served by the static file handler, a self-signed certificate that
expired in March, and a login page on plain HTTP. M1–M4 find the *code* that causes these; only
a look at the running machine shows that they are actually exposed.

M5 gives the owner's brother one button — **"Check this computer"** — and, for a device or
server he owns, a host field behind an explicit ownership statement. VibeScan then does what a
careful penetration tester does in the first ten minutes, and nothing more: it connects to a
short list of well-known ports, reads what each service says about itself, loads a handful of
well-known pages, inspects the TLS setup and (only when asked) checks whether a login page
throttles repeated requests. Every connection is logged with its address and port, every check
is read-only, and the results land in the same findings model, grade and triage workflow as a
code scan, plus a **Targets & ports** table.

This is the first time VibeScan opens a connection to anything but `127.0.0.1` after setup
(product spec §2 "Offline"). That exception is deliberate, user-initiated, gated, capped,
logged and switchable off; code scans stay provably offline (§3.6, §14.4).

## 2. Goals, non-goals, anti-goals

**Goals**

1. A new scan kind `network` with two target modes: **this machine** (default: the local
   listeners from the OS plus a connect check of `127.0.0.1` and the machine's own LAN
   addresses) and **host** (one IP or hostname the user attests to own).
2. Read-only probes: TCP connect over a curated ~60-port list, banners from services that
   speak first, one benign identification request for a fixed set of silent services, `GET`s of
   ~40 well-known console/debug/secret paths, TLS assessment through `ssl` handshakes,
   insecure-protocol detection, and an opt-in non-destructive rate-limit probe.
3. Findings in the existing 12 categories (`exposure`, `protocols`, `api_auth`, `rate_limit`;
   `dos` is reported as *not applicable — VibeScan never load-tests*), `source_tool = "network"`,
   rule ids `vibescan.net.<name>`, stable fingerprints from target + port + rule (+ path), template
   remediation, triage statuses carried across rescans of the same target.
4. A hard safety gate: attestation checkbox with versioned wording, retyped host, refusal list,
   public-host allow-list with a second confirmation, scope-dependent caps, a per-scan cancel
   that closes every socket within 1 s, a global kill switch, and an egress ledger that writes
   every outbound connection (`host:port`, purpose, outcome) to the scan's events.
5. The results page for a network scan: grade, severity tiles, **Targets & ports** (host, port,
   state, service, product/version, TLS grade), then the usual finding list.
6. Works on the brother's Windows 10/11 PC without admin rights, without inbound firewall
   rules, and without scaring his antivirus more than necessary.

**Non-goals (M5)**

- Ranges, CIDR blocks, LAN discovery or "scan my whole network" (backlog).
- UDP (SNMP, mDNS, DNS, NTP), raw sockets, SYN/FIN/Xmas scans, OS fingerprinting.
- Vulnerability lookup by product version (no CVE database offline; backlog).
- AI triage or review of network findings (the AI layer is code-anchored; backlog).
- A web-application crawler, spidering links, or following redirects off the target.
- Scanning sites on shared hosting platforms (`*.vercel.app`, `*.github.io`, …): the user does
  not own the machines (§5.4; a web-only check is backlog).
- Exports beyond what the code scan already has (SARIF/MD stay M7).

**Anti-goals (never, in any milestone)**

- Anything that could disrupt or attack a host: no exploits, no payloads, no fuzzing, no
  credential guessing or default-password tries, no anonymous FTP login, no `POST`/`PUT`/
  `DELETE`/`PATCH`, no request that changes state, no load or stress test, no slow-loris style
  held connections, no amplification. The DoS category is **detect-only from code**; the network
  module never measures how much a host can take.
- Scanning a host the user has not attested to own, or one the gate classifies as third-party.
- Hidden egress: no connection outside a granted network/email job, no resolver or HTTP call
  from a code scan, no telemetry, no "phone home" for version checks, no automatic opening of a
  discovered URL in the browser.
- Persisting secrets the probe happens to see: response bodies are fingerprinted in memory and
  discarded; a served `.env` is recorded as "N keys, values not stored".

## 3. Constraints and safety

### 3.1 Legal and ethical gate (the words the UI shows)

The New scan page shows the server's wording (`GET /api/network/policy`, §10.4), never a client
copy, so the stored attestation always matches what was on screen. Wording version `net-v1`:

> **Only check devices you own.**
> VibeScan will connect from this computer to the device you name, try about 60 common ports,
> read what the services say about themselves, load a few well-known pages and check its
> encryption. It never logs in, never sends attacks and never floods the device.
> Checking computers you do not own or are not allowed to test can be illegal, even when
> nothing breaks.
>
> ☐ **I own this device, or I have written permission from its owner to test it.**

For a host target the user must also retype the host exactly (case-insensitive, trailing dot
ignored). For a **public** target a second dialog follows (§11.2):

> **`<host>` is on the public internet (`<ip>`).** Your internet provider, the server's hosting
> company and security software along the way can see this check. Continue only if this server
> is yours. — [Cancel] [Check my server]

"This machine" needs only the checkbox (it is the user's own computer; no retype). The checkbox
is never pre-ticked and never remembered: every scan is a fresh, explicit statement.

### 3.2 What is stored per attestation

One `attestations` row per network scan (schema v4, §13.1): `scan_id`, `kind = "network"`,
`target_key` (normalised host, or `this_machine`), `target_label`, `ip` (pinned), `scope`
(`loopback | private | public`), `wording_version`, `wording_sha256` (of the exact text above),
`retyped` (bool), `public_confirmed` (bool), `created_at`. The row is kept when its scan is
deleted (`scan_id` set NULL) so the record of "who asserted what, when" outlives the results.
It is local-only data; nothing leaves the machine.

### 3.3 Caps (enforced in `app/netpolicy.py`, not by the probes' good manners)

| Cap | Loopback / this machine | Private (LAN) | Public |
|---|---|---|---|
| Concurrent TCP connections | 8 | 8 | 4 |
| Min spacing between new connections | 0 | 10 ms | 50 ms (≤ 20/s) |
| Connect timeout | 1.5 s (timeout = closed on loopback, §6.2) | 1.5 s | 2.0 s |
| Ports per target | curated 60 + ≤ 20 custom | same | same |
| Targets per scan | ≤ 5 (127.0.0.1 + ≤ 4 own LAN addresses) | 1 | 1 |
| Outbound connections per scan (hard) | 400 | 400 | 250 |
| HTTP requests per scan | 150 | 150 | 100 |
| HTTP requests in flight per target | 2 | 2 | 1 |
| TLS handshakes per scan | 32 (≤ 8 per port) | 32 | 24 |
| Bytes read per connection | banner 1 KiB; HTTP headers 16 KiB + body 64 KiB | same | same |
| Rate-limit probe | ≤ 20 `GET`s, ≥ 500 ms apart, one path | same | same, only if allow-listed (always true for public) |
| Scan wall clock | 180 s | 180 s | 180 s |

Exceeding a per-scan cap is not an error: the module stops opening connections for that phase,
logs one `warn` event ("connection limit reached; the remaining checks were skipped") and marks
the affected categories `partial` (§9.5). A probe asking for a connection outside its grant
(another IP, a port not in the plan) is a bug: `EgressDenied`, `error` event, scan `failed`.

### 3.4 Logging: every connection is visible

Every outbound attempt — DNS resolution included — goes through `netpolicy` and becomes one
`scan_events` row with `type = 'egress'` (§10.6):
`"connect 192.168.1.20:5432 tcp → open (12 ms)"`, `"tls 192.168.1.20:443 TLSv1.2-only → refused
by server"`, `"http GET 192.168.1.20:8080 /.env → 200 (41 ms)"`, `"resolve nas.local →
192.168.1.20"`. They are batched (one transaction per 0.5 s), never dropped, and listed on the
waiting screen and under `GET /api/scans/{id}/egress`. `network_json.egress` keeps totals
(connections, handshakes, HTTP requests, DNS lookups, bytes out/in, denied).

The user agent on every HTTP request is `VibeScan/<version> (owner-attested read-only check)`,
and the SMTP greeting is `EHLO vibescan.invalid`, so the target's own logs say what happened.

### 3.5 Kill switch, cancel and shutdown

- **Per scan**: `POST /api/scans/{id}/cancel` (existing). `netpolicy` closes every tracked
  writer of the scan's grant and refuses new connections at once; the job notices within one
  250 ms tick, finishes `cancelled` within 1 s.
- **Global (Settings)**: stored setting `network_enabled` (default `true`). Turning it off makes
  `POST /api/scans {kind:"network"}` answer `403 network_disabled` and calls
  `netpolicy.kill_all("disabled")`, which cancels a running network scan the same way.
- **Hard off (environment)**: `VIBESCAN_NETWORK_OFF=1` → `Settings.network_off = True`; the API
  refuses, the Settings toggle shows "turned off on this computer by VIBESCAN_NETWORK_OFF" and
  cannot override it. For a parent, a teacher or a corporate laptop.
- **Shutdown**: `JobRunner.stop()` sets `SHUTDOWN` on the token; the grant closes its sockets;
  the scan ends `failed` with the existing `INTERRUPTED_TEXT` (contract, cancel table).

### 3.6 Egress discipline for everything else

- No module outside `app/network/**` and `app/email/**` imports `netpolicy`'s connect helpers;
  a ruff `banned-api`/import test (§14.4) enforces it.
- `netpolicy.open_connection` without an active grant raises `EgressDenied`. Grants are created
  only by the `network_scan` and `email_scan` job functions, never in a request handler, except
  the gate's single pre-scan resolution (§5.3), which runs under a short-lived resolve-only grant.
- Code scans, the AI job and calibration never create a grant. The existing
  `smoke_test.py --check-egress` (scanner children behind a proxy sink) keeps passing unchanged;
  an in-process test additionally fails any non-loopback `connect`/`getaddrinfo` during a code
  scan (§14.4).
- The network job runs in the backend process (asyncio sockets), not in a child, because it
  executes no untrusted code; `run_hardened` is for scanners of uploaded files.

### 3.7 Windows, firewalls and antivirus

- Outbound only. VibeScan opens no listening socket beyond its own `127.0.0.1` port, so Windows
  Defender Firewall never prompts. No admin rights are needed (`psutil.net_connections` works
  unprivileged on Windows; process names may be missing, which is fine).
- Defender for Endpoint, CrowdStrike and similar EDRs can raise "port scan" alerts on bursts of
  connections; hence concurrency ≤ 8, ~60 ports and no SYN tricks. README and the network form
  say: "Your antivirus may mention a port scan — that is this check. On a work computer, ask
  first."
- Windows answers a connect to a closed **loopback** port only after its SYN retries (≈ 1–2 s),
  so on loopback a timeout counts as *closed*, never *filtered* (§6.2).
- `ssl` on Windows loads the system store via `load_default_certs()`; VibeScan also loads
  `certifi` (already present through httpx) so verification works on uv's standalone Python on
  macOS too.
- `setup.cmd`'s smoke run does **not** run a network scan (no surprise AV alert during setup);
  `scripts/smoke_test.py --network` is an explicit, separate check (§14.6).

### 3.8 Constraints inherited from the contracts

Additive API only, ISO-8601 UTC `Z` timestamps, error envelope `{error:{code,message,hint}}`,
`X-VibeScan: 1` + JSON content type on every mutating route (`LocalOnlyMiddleware`, unchanged),
ruff line length 100, `uv run pytest -q` / `ruff check` / `ruff format --check` clean at every
commit, small conventional commits. M5 changes neither `SCHEMA_VERSION`, `db/migrations.py`,
`db/models.py`, `jobs/pipeline.py` nor anything under `app/findings/**` (§12).

## 4. What exists already (main v0.3.0 @ `d1ca880`)

| Area | State on main | M5 consequence |
|---|---|---|
| Egress | No outbound connection after setup. `security.py` holds only the loopback API guards (`LocalOnlyMiddleware`: Host allow-list, `X-VibeScan: 1` on mutating routes, `Sec-Fetch-Site`, JSON/multipart content types) and headers (CSP `connect-src 'self'`). httpx clients use `trust_env=False` and talk to Ollama on loopback only. | `netpolicy` (foundation) is the first outbound path; the API guards are reused untouched. |
| Egress proof | `scripts/smoke_test.py --check-egress` gives scanner children a loopback proxy sink (`VIBESCAN_CHILD_PROXY_FOR_TESTS`) and fails on any connect; `doctor.py --check-egress` wraps it. | Unchanged; M5 adds the in-process code-scan test and an opt-in `--network` smoke step (§14.6). |
| Schema | v3. `scans.mode` (str; spec vocabulary already lists `network`/`email`), `scans.network_json` (`"{}"`, unused since v1), `diagnostics_json` merged by key (R17), `findings.file` nullable, `source_tool` vocabulary already includes `network`. | v4 adds `kind`, `target_json`, `attestations` (foundation, §13.1). `network_json` gets its first writer. |
| Jobs | One worker, `(kind, key)` jobs, priority lane for AI (R32), `register_job_kind`, `register_on_startup`, per-instance cancel tokens (R34), `mark_interrupted` fails every unfinished scan row and deletes its findings (R42); `_mark_crashed` only for kind `scan`. `job_scan_id` maps `scan` and `ai_run` only. | Foundation extends crash handling and `job_scan_id` to scan-row kinds (§13.3). Key of a network job = its scan id, so `/cancel`, `DELETE` and bulk delete work unchanged (R29). |
| Events | `ScanEvents` (`log`, `progress` monotonic + throttled, `band`, `findings`, `diagnostic`, `done`), R39 detail window (50 plain + 20 finding + 20 AI). | M5 uses `ScanEvents` as-is; `type='egress'` rows need their own bucket so they never push the phase log out (§13.4). |
| Findings | `FindingDraft`, `persist_drafts` (dedupes exactly on `(source_tool, rule_id, file, line_start, line_end)` — every network row would collapse into one per rule), v2 fingerprints from file + matched lines, `compute_summary` (pure), `CARRY_STATUSES`. M3 owns `app/findings/**`. | M5 persists through its own `app/network/persist.py` (§8.4) and only *calls* `compute_summary`. |
| API | `POST /api/scans` takes `ScanCreateIn {upload_id, mode: full|targeted, categories, ai, project_id}`; `ScanOut.display_name` comes from the upload; projects resolve by upload name (`resolve_project`). Settings: `allow_dns_live` (M6 uses it), no network keys. | Foundation turns the body into a kind-discriminated union and derives `display_name` from the target for non-code scans (§13.2). |
| Frontend | `/scan/new` is code-only (drop zone, Full/Targeted, AI switch); waiting screen phases `kScanPagePhases` (code); results page code-only; `models.dart` already renders "no file" for file-less findings; `remediation.dart` splits why/fix; `safeExternalUri` guards links. `ai_api.dart` is the precedent for a feature-owned API file. | Kind switcher + results shell (foundation); M5 adds `features/network/**`. |
| Dependencies | fastapi, httpx (brings `h11`, `certifi`), psutil, defusedxml, regex, bandit… **not** `cryptography` or `publicsuffixlist`. | Foundation adds `cryptography` and `publicsuffixlist` (M5 + M6) and pins `h11` explicitly; users rerun setup once (`run` refuses on a changed `uv.lock`). |

## 5. Target model and attestation

### 5.1 Request shape (one of two targets)

```
target: {"mode": "this_machine"}
      | {"mode": "host", "host": "<IP literal or hostname>", "retyped": "<same>"}
```

### 5.2 Host syntax (`app/network/gate.py::parse_host`)

Accepted: an IPv4 literal, an IPv6 literal with or without brackets (zone ids rejected), or a
hostname: IDNA-encoded (`idna` codec, UTS-46 not required), ≤ 253 chars, labels 1–63 chars of
`[a-z0-9-]` not starting/ending with `-`, one trailing dot dropped, lower-cased. `localhost` and
`*.localhost` are loopback without resolution.

Refused with `422 invalid_target` and a hint that says what to type instead:

| Input | Hint |
|---|---|
| a URL (`http://…`, anything with `/`, `?`, `#`, `@`) | "Type only the device name or IP, without http:// or a path" |
| `host:port` | "Leave the port out; add extra ports below" |
| a range, CIDR, wildcard or list (`10.0.0.0/24`, `10.0.0.1-9`, `*`, `,`, whitespace) | "VibeScan checks one device at a time" |
| empty, > 253 chars, control or bidi characters (`textcheck.has_forbidden_controls`) | "Check the spelling" |

`retyped` must equal `host` after the same normalisation, else `422 target_mismatch`
("The two addresses differ; type the same address twice").

### 5.3 Resolution and pinning

1. IP literal → no lookup. Hostname → one `getaddrinfo(host, None, type=SOCK_STREAM)` through
   `netpolicy.resolve` under a resolve-only grant (5 s timeout, logged as an egress event once the
   scan row exists). Failure → `422 target_unresolved` ("This computer cannot find <host>; check
   the name or use its IP address").
2. Every returned address is classified (§5.4). If **any** address is refused, the target is
   refused (a name that also points at metadata or a third party is not "yours").
3. The first IPv4 address (else the first IPv6) is **pinned** in `target_json.ip`. The job only
   ever connects to the pinned IP; TLS SNI and the HTTP `Host` header use the typed hostname.
   There is no second lookup, so DNS rebinding cannot move the scan elsewhere.
4. A pinned resolution older than 15 min when the job starts (long queue) is re-done once
   through the same gate; a changed address *scope* (private → public) fails the scan with
   `target_changed`; a changed address within the same scope is used and logged.

### 5.4 Classification and refusals

| Class | Ranges / names | Outcome |
|---|---|---|
| refused: not a host | `0.0.0.0/8`, `255.255.255.255`, `224.0.0.0/4`, `240.0.0.0/4`, `::`, `ff00::/8`, IPv4-mapped forms of these | `403 target_forbidden` "That is not a single device address" |
| refused: link-local / metadata | `169.254.0.0/16` (covers cloud metadata `169.254.169.254`), `fe80::/10`, `fd00:ec2::254`, names `metadata.google.internal`, `metadata`, `instance-data` | `403 target_forbidden` "VibeScan never checks link-local or cloud metadata addresses" |
| refused: well-known third party | registrable domain (PSL, ICANN section) in `app/network/third_party.txt` (~80 entries: google, youtube, facebook, instagram, whatsapp, microsoft, live, office, azure, apple, icloud, amazon, aws, cloudflare, github, gitlab, openai, anthropic, x/twitter, linkedin, netflix, paypal, stripe, … and the big CDNs/resolvers), or an IP in the public-resolver list (`8.8.8.8`, `8.8.4.4`, `1.1.1.1`, `1.0.0.1`, `9.9.9.9`, `149.112.112.112`, `208.67.222.222`, `208.67.220.220` and their IPv6 forms) | `403 third_party_target` "This address belongs to a large online service, not to you" |
| refused: hosting platform | the hostname's public suffix differs between the PSL with and without its PRIVATE section (`vercel.app`, `netlify.app`, `github.io`, `herokuapp.com`, `pages.dev`, `web.app`, `firebaseapp.com`, `onrender.com`, `fly.dev`, `azurewebsites.net`, `s3.amazonaws.com`, …) | `403 hosted_platform` "Sites on <suffix> run on the hosting company's machines; VibeScan only checks machines you run yourself" |
| loopback | `127.0.0.0/8`, `::1`, `localhost` | allowed; attestation only |
| private | RFC 1918, `100.64.0.0/10` (CGNAT, incl. Tailscale), `fc00::/7`, `.local`/`.lan`/`.home.arpa` names resolving into these | allowed; attestation + retype |
| public | everything else `is_global` | allowed only when the typed host (or its IP) is on the allow-list **and** `public_confirmed: true`; otherwise `403 public_not_allowed` (hint "Add it under Settings → Network → Allowed servers") or `409 public_confirmation_required` (the UI then shows the second dialog and resends) |

The third-party list is a speed bump against typos and curiosity, not a guarantee; the
attestation and the public allow-list are the gate. The list is plain text, reviewed, MIT, and
covered by a test that every entry is a registrable domain.

### 5.5 Public allow-list

Stored setting `network_allowlist: list[str]` (≤ 50 entries; each a normalised hostname or IP
literal; no wildcards or CIDR). Managed only through `POST /api/network/allowlist` (body
`{host, confirm: true}`, validated by `parse_host`, refused for the forbidden / third-party /
hosting classes) and `DELETE /api/network/allowlist/{host}`; never through `PATCH
/api/settings`, so one validator guards it. Adding is the "second confirmation" of product spec
§2 in a different place and at a different time from the scan itself. Loopback and private
hosts never need it.

### 5.6 This-machine target set

`app/network/local.py::local_targets()` (no egress, `psutil` only):

- `127.0.0.1` (always) and `::1` when an IPv6 loopback listener exists;
- each address of an interface that is up (`net_if_stats`), IPv4 first, excluding loopback,
  link-local, `0.0.0.0`, and adapters whose name matches virtual/VPN-only patterns (`vEthernet`,
  `docker`, `br-`, `veth`, `utun`, `awdl`, `llw`, `vmnet`), at most 4;
- listeners from `psutil.net_connections(kind="inet")` with status `LISTEN` (bind address,
  port, pid → process name when allowed). macOS raises `AccessDenied` for non-root callers:
  fall back to `netstat -an -p tcp` (argv list, 10 s timeout, parsed `LISTEN` rows) and mark
  `listeners_source = "netstat"`; Linux/Windows use psutil.

`target_json` for this machine: `{mode: "this_machine", label: "This computer", ips: [...],
scope: "loopback"}` (scope is `loopback` because every address belongs to the machine itself;
severities follow the *bind* of each listener, §8.2).

## 6. Probes

Package `backend/app/network/` (all new, M5): `gate.py` (§5), `local.py` (§5.6), `ports.py`
(port plan), `tcp_scan.py`, `banners.py`, `conversations.py`, `http_probe.py` (minimal HTTP/1.1
client on `netpolicy` streams + `h11`), `consoles.py` (path list + fingerprints), `tls_check.py`
(§7), `ratelimit.py`, `mapper.py` (§8), `persist.py`, `job.py` (§9), `plugin.py`,
`third_party.txt`, `remediation/*.md`. Every socket is opened by
`netpolicy.open_connection(ip, port, purpose=…, ssl=…, server_hostname=…, timeout=…)`; no
module calls `socket`, `asyncio.open_connection`, `ssl.wrap_socket` or httpx directly (§14.4).

Principles for every probe: one connection does one thing and is closed; no probe writes before
the service has been identified as the kind the probe expects (except the fixed identification
requests in §6.4); no credentials, cookies, query strings or request bodies; everything read is
capped and kept in memory only; anything stored is a short, sanitised signature (control and
bidi characters escaped, ≤ 200 chars, never a secret value).

### 6.1 Port plan (`ports.py`)

57 TCP ports, hand-curated from IANA assignments and common framework defaults (not
`nmap-services`; product spec §20 risk 8, licensing). Each entry: `port, service, family, speaks_first, tls, id_probe`.

| Family | Ports |
|---|---|
| Remote access | 22 ssh, 23 telnet, 3389 rdp, 5900 vnc |
| File sharing | 21 ftp, 445 smb |
| Mail | 25 smtp, 110 pop3, 143 imap, 465 smtps, 587 submission, 993 imaps, 995 pop3s |
| Web / dev servers | 80, 443, 3000, 4200, 5000, 5173, 7860 (Gradio), 8000, 8080, 8081, 8443, 8501 (Streamlit), 8888 (Jupyter), 9000 |
| Databases | 1433 mssql, 1521 oracle, 3306 mysql, 5432 postgres, 5984 couchdb, 6333 qdrant, 6379 redis, 7474 neo4j, 8086 influxdb, 8123 clickhouse, 9200 elasticsearch, 11211 memcached, 27017 mongodb |
| Queues | 5672 amqp, 9092 kafka, 15672 rabbitmq-management |
| Infrastructure | 2375 docker, 2376 docker-tls, 2379 etcd, 5601 kibana, 6443 kube-apiserver, 8200 vault, 8500 consul, 9001 minio-console, 9090 prometheus, 10250 kubelet |
| Debuggers / local AI | 1234 lm-studio, 5678 debugpy, 9229 node-inspector, 11434 ollama |

**Custom ports**: ≤ 20 extra, 1–65535, de-duplicated; they get connect + passive banner read +
(if silent) one TLS ClientHello and one `GET /`. **Never-send ports** (connect only, no bytes
written, whatever the plan says): 9100, 515, 631 (printers print whatever they receive), 5678
(debugpy), 502 (Modbus), 102 (S7), 47808 (BACnet), 20000 (DNP3). They are accepted in
`custom_ports` but only ever get a connect; the form says so next to the field.

### 6.2 TCP connect (`tcp_scan.py`)

- `netpolicy.open_connection(ip, port, purpose="connect", timeout=…)`; caps from §3.3; ports in
  plan order shuffled within the family so services of one kind are not hit back-to-back.
- Outcome per port: connected → `open` (connect time recorded, socket closed at once —
  half-open never); `ConnectionRefusedError` → `closed`; timeout → `filtered`, except on loopback
  where it is `closed` (Windows SYN retry, §3.7); `OSError` network/host unreachable → whole
  target `unreachable` after 3 consecutive, remaining ports skipped (`partial`).
- Recorded: `{port, state, connect_ms}` per port; `closed`/`filtered` ports are summarised
  (counts) and not listed individually in `network_json` unless custom.
- Never: raw sockets, SYN/half-open scans, source-port tricks, IP fragmentation, retries of a
  closed port, more than one connect per port in this phase.

### 6.3 Passive banners (`banners.py`)

For every open port whose plan entry `speaks_first` (ssh, ftp, smtp, submission, pop3, imap,
mysql, telnet, vnc) or that is custom/unknown: connect, **write nothing**, read up to 1 KiB or
2 s, close. For 465/993/995 the read happens inside TLS (handshake by §7's default context).

- Parsers: SSH `SSH-2.0-<software>`; FTP/SMTP `220 …`; POP3 `+OK`; IMAP `* OK`; MySQL v10
  handshake (version string, `ssl` capability flag); Telnet (any `IAC` byte `0xFF` or a
  `login:` prompt — VibeScan never answers negotiation); VNC `RFB 003.00x`.
- Recorded: `service`, `product`, `version` (when the banner states them), `banner` (sanitised,
  ≤ 200 chars).
- Never: send a username, answer Telnet options, request VNC security types, keep the connection.

### 6.4 Identification requests and protocol conversations (`conversations.py`)

A fixed table of one-request (or one short exchange) probes, each sent only to a port whose
plan entry names it (or whose banner identified it), each followed by the protocol's polite
goodbye where one exists. Response read ≤ 1 KiB (HTTP: headers + ≤ 1 KiB body, then discarded).

| Service | Exchange | Learns |
|---|---|---|
| SMTP 25/587 | after banner: `EHLO vibescan.invalid` → read capability lines → `QUIT` | `STARTTLS`, `AUTH` mechanisms offered before TLS |
| FTP 21 | after banner: `FEAT` → read → `QUIT` | `AUTH TLS` offered or not |
| POP3 110 | after banner: `CAPA` → read → `QUIT` | `STLS` |
| IMAP 143 | after banner: `a1 CAPABILITY` → read → `a2 LOGOUT` | `STARTTLS`, `LOGINDISABLED` |
| PostgreSQL 5432 | `SSLRequest` (8 bytes `00 00 00 08 04 d2 16 2f`) → one byte `S`/`N` → close | TLS available or not |
| Redis 6379 | `PING\r\n` (inline) | `+PONG` = no auth; `-NOAUTH` = auth; `-DENIED` = protected mode |
| Memcached 11211 | `version\r\n` | `VERSION x` = open |
| Elasticsearch 9200 | `GET /` | 200 JSON with `cluster_name` = open; 401 = secured |
| CouchDB 5984 | `GET /`, then `GET /_all_dbs` (status only) | 200 on `_all_dbs` = admin party |
| Docker 2375 | `GET /_ping`, then `GET /version` | `OK` + engine version = unauthenticated engine |
| Docker 2376 / kubelet 10250 / kube-apiserver 6443 | TLS handshake (client cert requested?) then `GET /version` (6443) or `GET /pods` (10250, **status only**, body unread) | anonymous access enabled or not |
| etcd 2379 | `GET /version` | reachable without TLS/auth |
| Consul 8500 / Vault 8200 / Prometheus 9090 | `GET /v1/status/leader` / `GET /v1/sys/health` / `GET /api/v1/status/buildinfo` | reachable without auth; version |
| Qdrant 6333 / Kibana 5601 / InfluxDB 8086 / ClickHouse 8123 / Neo4j 7474 | `GET /collections` (status only) / `GET /api/status` / `GET /ping` / `GET /ping` / `GET /` | open vs secured |
| Ollama 11434 / LM Studio 1234 | `GET /api/version` / `GET /v1/models` (status only) | local model server reachable |
| Node inspector 9229 | `GET /json/version` | DevTools protocol open (remote code execution) |
| Jupyter 8888 | `GET /api`, then `GET /api/kernels` (status only) | 200 on kernels = no token (remote code execution) |
| MongoDB 27017, MSSQL 1433, Oracle 1521, AMQP 5672, Kafka 9092, SMB 445, RDP 3389, debugpy 5678 | **connect only** | port-level finding, confidence MEDIUM, remediation says how to verify auth |

Never: `AUTH`, `USER`/`PASS`, `LOGIN`, Redis `INFO`/`CONFIG`/`KEYS`, Memcached `stats`/`get`,
ES `_search`/`_cat`, Docker `containers/json`, CouchDB document reads, Jupyter kernel or terminal
creation, inspector WebSocket upgrade, SQL of any kind, any write command.

### 6.5 HTTP(S) fingerprinting and console paths (`http_probe.py`, `consoles.py`)

**Which ports.** Every open port in the web family, every port whose TLS handshake (§7.1)
succeeded and every silent custom port. Scheme: `https` when the default TLS handshake
succeeds, else `http`; a port answering both is recorded once as `https`.

**Client.** A minimal HTTP/1.1 client on `netpolicy` streams with `h11` for parsing (no httpx:
it cannot pin the IP while keeping SNI and `Host`, and it would be a second egress path).
Request: `GET <path> HTTP/1.1`, `Host: <typed host or ip>[:port]`, `User-Agent` (§3.4),
`Accept: */*`, `Connection: close`; no cookies, no `Authorization`, no body, no query string.
Timeouts: connect per §3.3, headers 5 s, body 5 s. Read caps: headers 16 KiB, body 64 KiB (the
rest is not read; the socket is closed). Redirects are **never followed**; `Location` is
recorded when it is same-origin, else only its host. Decompression: `identity` only
(`Accept-Encoding` not sent).

**Root request.** `GET /` per HTTP service. Recorded: status, `Server`, `X-Powered-By`,
`Strict-Transport-Security` presence, `<title>` (≤ 120 chars), whether a password field is
present (`<input … type=password`), framework error/landing signatures (Django `DEBUG = True`
page, Werkzeug debugger, Laravel Ignition/Whoops, Spring Whitelabel, Express `Cannot GET`,
Next.js dev overlay, Vite dev client, "Index of /" listings, phpMyAdmin/Adminer/pgAdmin/Grafana/
Jenkins/Kibana/RabbitMQ/MinIO/Portainer/Gradio/Streamlit/Jupyter titles).

**SPA canary.** Before the path list, `GET /vibescan-<16 hex>-check` once per service. If it
answers 200, its status + length bucket + title + body hash become the *fallback signature*:
later 200 answers matching it are `absent` (a single-page app answers every path with
`index.html`), so `/.env` on a Vite app is never a false CRITICAL. As built: besides that GET
canary, one `HEAD` canary per extension of the HEAD-only paths (`/vibescan-<16 hex>-check`,
`….sql`, `….sqlite3`), because a catch-all route may type its answer by extension. A HEAD-only
path is never proven by a missing `Content-Type`, `text/plain`, JSON, HTML or `Content-Length: 0`;
and when any canary got a 200 with the same media type, the HEAD-only path is `absent` whatever
its size.

**Path list** (GET unless marked HEAD; tier A always, tier B while the HTTP budget allows):

| Tier | Paths |
|---|---|
| A (16) | `/.env` `/.git/HEAD` `/admin` `/docs` `/openapi.json` `/swagger-ui/` `/graphql` `/actuator` `/actuator/env` `/phpmyadmin/` `/adminer.php` `/console` `/__debug__/` `/server-status` `/metrics` `/login` |
| B (22) | `/.env.local` `/.env.production` `/.git/config` `/.svn/entries` `/.DS_Store` `/redoc` `/swagger.json` `/v3/api-docs` `/api-docs` `/graphiql` `/h2-console` `/manager/html` `/wp-admin/` `/debug/pprof/` `/_profiler` `/telescope` `/phpinfo.php` `/elmah.axd` `/api/users` `/api/admin` `/signin` `/api/auth/login` |
| HEAD only (3) | `/actuator/heapdump` `/backup.sql` `/db.sqlite3` (status, `Content-Type`, `Content-Length` only — the body may be gigabytes of secrets) |

Services identified as a specific non-web product (Elasticsearch, Ollama, Docker, …) skip the
path list; their §6.4 probe already answered.

**Classification per path**: 200 + the path's fingerprint → `exposed`; 200 without it or
matching the fallback signature → `absent`; 401/403 → `protected`; 3xx → `redirect` (to login
→ `protected`); 404/405/410 → `absent`; 5xx → `error` (recorded, no finding). Fingerprints:
`.env` ≥ 2 lines `^[A-Z][A-Z0-9_]{1,63}=` and not HTML; `.git/HEAD` `^ref: refs/` or 40 hex;
`.git/config` `[core]`; `actuator` JSON `_links`; `actuator/env` JSON `propertySources`;
OpenAPI JSON `"openapi"`/`"swagger"`; Swagger UI `swagger-ui`; GraphQL explorer `graphiql` /
`GraphQL Playground` / Apollo sandbox, or JSON `errors` mentioning a missing query;
`server-status` "Apache Server Status"; `metrics` `# HELP` + `# TYPE`; pprof "Types of profiles
available"; H2 "H2 Console"; Werkzeug "Werkzeug Debugger"/`__debugger__`; phpinfo `PHP Version`
table; Telescope/Profiler/Elmah titles; admin APIs: JSON array/object with `email`/`username`/
`role` keys (confidence LOW).

**Recorded** per path: `{path, method, status, class, length_bucket, title?, signature?}` where
`signature` is the fingerprint name, never body text. For `.env`: `{keys: <count>}` and the key
*names* only when they look like `*_SECRET|*_KEY|*_TOKEN|*PASSWORD*|DATABASE_URL` (names, never
values), so the remediation can say "rotate JWT_SECRET and DATABASE_URL".

**Never**: other methods, form submission, following links or redirects, query strings
(GraphQL is never sent a query, introspection included), fetching a discovered URL a second
time, storing bodies, opening a URL in the browser (UI shows copyable text only).

### 6.6 Rate-limit probe (`ratelimit.py`, opt-in, non-destructive)

Off by default (`probes.rate_limit = false`); the form explains "sends up to 20 page requests to
one login page, half a second apart, and stops at the first sign of a limit".

1. **Candidate**: after §6.5, the first service (scheme https before http) with one of `/login`,
   `/signin`, `/api/auth/login`, `/auth/login`, `/user/login` answering 200/401/405, or whose
   root page had a password field (then `/`). One candidate per scan. None → coverage
   `rate_limit: skipped / no_login_page`.
2. **Sequence**: up to 20 sequential `GET`s of that path, each on a fresh connection, ≥ 500 ms
   apart (≥ 9.5 s total), never concurrent with any other request to that target.
3. **Stops** at the first: `429`; `503` with `Retry-After`; any other `5xx` ("the server
   answered with errors; stopped so as not to strain it"); a response slower than both 1 s and
   3× the median of the first three (one 2 s pause and one retry; still slow → stop); a
   connection error; cancel.
4. **Observes**: status sequence, `RateLimit-*` / `X-RateLimit-*` / `Retry-After` headers, the
   request number of the first 429.
5. **Outcomes**: `limited` → INFO `rate_limit_present`; `headers_only` (limit headers, no 429)
   → INFO `rate_limit_present` (confidence MEDIUM); `not_observed` (20 non-429 answers, no
   headers) → `no_rate_limit_observed` (MEDIUM / LOW confidence, §8); `stopped` → no finding,
   `rate_limit: partial`, warn event.

The finding is honest about its limit: "20 page loads of /login in 10 s were all answered.
This does not prove that password attempts are unlimited (VibeScan never tries passwords); the
code scan's rate-limit check looks at the login handler itself."

**Never**: `POST`, credentials, form submission, account names, more than 20 requests, bursts,
continuing after a 429/5xx, running against a host that is not attested (public hosts are
allow-listed by construction). Account lockout is a denial of service against the owner;
that is why no attempt is ever made.

### 6.7 Listeners of this machine (`local.py`)

This-machine mode only, no egress. For each LISTEN socket: bind address, port, process name
(when readable). Classes: bound to `0.0.0.0` / `::` / a LAN address → `exposed_bind`; bound to
`127.0.0.1` / `::1` → `loopback_bind`. The connect phase then targets `127.0.0.1` for
loopback-bound ports and the first LAN address for exposed ones (a self-connect through the LAN
address bypasses the local firewall, so reachability from *other* machines is inferred from the
bind, confidence MEDIUM, and the remediation names the firewall). Listeners of VibeScan itself
(its port, its Ollama) are labelled "VibeScan" and produce INFO only.

## 7. TLS assessment (`tls_check.py`)

Python's `ssl` module only (handshakes; no hand-built ClientHellos), `cryptography` for the
certificate (foundation dependency). Every handshake goes through
`netpolicy.open_connection(..., ssl=ctx, server_hostname=sni)` with a 5 s handshake timeout and
counts toward the TLS cap (§3.3). SNI = the typed hostname; none for IP targets.

### 7.1 Which ports

Plan entries with `tls` (443, 465, 993, 995, 2376, 6443, 8443, 10250), any web-family port whose
first byte exchange is TLS, and silent custom ports. Ports are assessed in that order until the
cap; a port not reached gets `tls.grade = "?"` and the `protocols` category `partial`
(`cap_reached`).

### 7.2 Handshakes per port (≤ 8, in this order; each closed right after the handshake)

| # | Context | Learns |
|---|---|---|
| 1 | default client context, `CERT_NONE`, `check_hostname=False`, TLS 1.2–1.3 | it is TLS; negotiated version + cipher; DER leaf via `getpeercert(binary_form=True)` |
| 2 | `CERT_REQUIRED`, `check_hostname=True` (hostname targets), trust = system store (`load_default_certs()`) + `certifi` | chain trusted? hostname/IP matches? (`SSLCertVerificationError.verify_code` / `verify_message`) |
| 3 | `minimum_version = maximum_version = TLSv1_3` | TLS 1.3 offered |
| 4 | `min = max = TLSv1_2` | TLS 1.2 offered |
| 5 | `min = max = TLSv1_1`, `set_ciphers("ALL:@SECLEVEL=0")` | TLS 1.1 offered (legacy) |
| 6 | `min = max = TLSv1`, same ciphers | TLS 1.0 offered (legacy) |
| 7 | TLS 1.2 max, `set_ciphers("RC4:3DES:NULL:EXPORT:aNULL:eNULL:@SECLEVEL=0")` | a broken cipher accepted |
| 8 | TLS 1.2 max, `set_ciphers("kRSA:@SECLEVEL=0")` | static-RSA (no forward secrecy) accepted |

**Local capability, not server facts.** Python built against OpenSSL 3 may refuse to *offer*
TLS 1.0/1.1 or RC4/3DES at all. Before the first legacy handshake of a scan, `tls_check`
determines once per process whether the local library can build such a context and offer it
(`ssl.HAS_TLSv1`, `HAS_TLSv1_1`, context creation and `set_ciphers` not raising, and the
client-side `SSLError.reason` on failure: `NO_PROTOCOLS_AVAILABLE`, `NO_CIPHERS_AVAILABLE`,
`UNSUPPORTED_PROTOCOL` raised before any bytes were sent). When it cannot, rows 5–8 are recorded
as `unavailable` (not "not offered"), the port's grade is capped at "B?" in the UI wording
("could not test old TLS versions on this computer") and `protocols` is `partial`
(`tls_probe_limited`). A server alert (`TLSV1_ALERT_PROTOCOL_VERSION`, `HANDSHAKE_FAILURE`,
`INSUFFICIENT_SECURITY`) after the ClientHello means **not offered**. The builder verifies the
exact reasons on the uv-managed Python for Windows and macOS (§16).

### 7.3 Certificate facts (from the DER of handshake 1)

Subject CN, SAN DNS/IP names (≤ 20), issuer CN, serial (hex), `not_before`, `not_after`,
`days_left`, signature hash, key type and size (RSA bits / EC curve / Ed25519), self-signed
(issuer == subject and the signature verifies with its own key), chain trusted (handshake 2),
hostname/IP match (handshake 2 for names; SAN IP compare for IP targets). Stored as
`tls.cert` (no PEM, no extensions beyond SAN). Parse failure → `tls.cert = null`, event warn.

### 7.4 Grade (deterministic; shown in Targets & ports)

| Grade | Rule (first match wins) |
|---|---|
| F | expired or not-yet-valid certificate; a broken cipher (row 7) accepted; RSA < 1024 |
| C | TLS 1.0 or 1.1 offered; self-signed or untrusted chain; hostname mismatch; RSA < 2048 / EC < 256; SHA-1 signature |
| B | TLS 1.2+ only and a valid trusted certificate, but static RSA accepted, or the certificate expires within 30 days, or (public HTTPS) no HSTS |
| A | TLS 1.2+ only, TLS 1.3 offered, trusted valid certificate ≥ 30 days left, no weak ciphers, (public HTTPS) HSTS present |
| ? | not assessed (cap, handshake error) |

Grades never mix in non-TLS findings and are a display summary only; scoring uses the findings.
"B?" / "A?" when rows 5–8 were `unavailable` (the UI explains the question mark).

### 7.5 Never

No renegotiation, no heartbeat, no session-resumption tricks, no client certificates, no
downgrade probes beyond the eight handshakes, no TLS on a never-send port, no handshake after
the cap, no data sent inside the TLS session except the §6.4/§6.5 requests.

## 8. Findings mapping (`mapper.py`)

### 8.1 Severity column used

Each rule has three severities. **Host mode**: the target's scope (`loopback`, `private`,
`public`). **This machine**: per listener bind (§6.7) — `exposed_bind` uses *Private* (other
machines on the network can reach it), `loopback_bind` uses *Loopback*. Confidence: **H** the
protocol answered as described (banner, probe reply, fingerprint); **M** inferred from an open
port or a bind without a protocol confirmation; **L** heuristic.

### 8.2 Rules (`rule_id = vibescan.net.<name>`, `source_tool = "network"`)

| `<name>` | Trigger | Category | CWE | Loopback / Private / Public | Conf. | Remediation gist |
|---|---|---|---|---|---|---|
| `db_port_exposed` | database port open (§6.1 family), auth not confirmed either way | exposure | CWE-1327 | info / high / critical | M (H when identified) | bind to 127.0.0.1 or a private network; firewall the port; require a password |
| `datastore_no_auth` | Redis `+PONG`, Memcached `VERSION`, ES 200 JSON, CouchDB `_all_dbs` 200, Qdrant `collections` 200, etcd `version` without TLS | exposure | CWE-306 | low / critical / critical | H | enable auth (`requirepass`, `xpack.security`, CouchDB admin), bind locally, rotate data you can't vouch for |
| `container_api_exposed` | Docker `/_ping` OK on 2375, kubelet `/pods` 200 | exposure | CWE-306 | low / critical / critical | H | never expose the Docker socket over TCP; use TLS client certs; kubelet `--anonymous-auth=false` |
| `remote_debugger_exposed` | Node inspector `/json/version`, Jupyter kernels 200, Werkzeug debugger page; debugpy 5678 open | exposure | CWE-489 | low / critical / critical | H (debugpy M) | turn the debugger off outside development; bind it to 127.0.0.1; set a Jupyter token |
| `admin_console_exposed` | phpMyAdmin, Adminer, pgAdmin, Grafana, Jenkins, Kibana, RabbitMQ, MinIO, Portainer, Tomcat manager, H2, wp-admin | exposure | CWE-1327 | info / medium (high without login) / high (critical without login) | H | put admin tools behind a VPN or localhost; change default passwords; remove unused tools |
| `debug_endpoint_exposed` | `/actuator`, `/__debug__/`, `/server-status`, `/debug/pprof/`, `/_profiler`, `/telescope`, `phpinfo`, `elmah`, Django/Laravel debug pages; `/actuator/env` or `heapdump` 200 → critical | exposure | CWE-215 | info / high / high (critical for env/heapdump) | H | `DEBUG=False`; restrict actuator endpoints; remove phpinfo |
| `secret_file_exposed` | `/.env*` 200 with ≥ 2 keys | exposure | CWE-538 | low / critical / critical | H | stop serving the project folder; move `.env` out of the web root; **rotate every listed key** |
| `source_repo_exposed` | `/.git/HEAD`, `/.git/config`, `/.svn/entries` (`/.DS_Store` → medium) | exposure | CWE-527 | info / high / high | H | deploy build output only; deny dot-paths in the server config |
| `backup_file_exposed` | `HEAD /backup.sql`, `/db.sqlite3` 200 non-HTML | exposure | CWE-530 | low / critical / critical | H | delete backups from the web root; rotate credentials in them |
| `metrics_exposed` | Prometheus text on `/metrics`, Prometheus/Consul API without auth | exposure | CWE-200 | info / medium / medium | H | protect metrics with auth or a private listener |
| `directory_listing` | "Index of /" | exposure | CWE-548 | info / medium / medium | H | turn directory listing off |
| `remote_access_exposed` | RDP 3389, VNC 5900, SMB 445 open | exposure | CWE-1327 | info / medium / high | M (VNC H) | restrict to the LAN or a VPN; never forward these ports on the router |
| `local_ai_exposed` | Ollama, LM Studio, Gradio, Streamlit reachable | exposure | CWE-306 | info / medium / high | H | bind to 127.0.0.1 (`OLLAMA_HOST=127.0.0.1`); Gradio `share=False`, auth |
| `infra_port_exposed` | AMQP, Kafka, Consul, Vault, etcd (TLS) open | exposure | CWE-1327 | info / medium / high | M | private network only; enable auth/ACLs |
| `listener_all_interfaces` | this machine: any other listener bound to all interfaces | exposure | CWE-1327 | — / low / — | M | bind development servers to 127.0.0.1 (`--host 127.0.0.1`) |
| `listeners_loopback` | this machine: one consolidated row listing loopback-only listeners (VibeScan's own port and Ollama labelled) | exposure | — | info / — / — | H | nothing to do; shown so "nothing exposed" is visibly checked |
| `version_disclosed` | banner or `Server`/`X-Powered-By` with a version number | exposure | CWE-200 | info / info / low | H | hide version strings; keep the software updated |
| `telnet_exposed` | Telnet answers | protocols | CWE-319 | info / high / critical | H | disable Telnet; use SSH |
| `ftp_plaintext` | FTP without `AUTH TLS` (with it → low "TLS optional") | protocols | CWE-319 | info / high / high | H | use SFTP/FTPS-only |
| `smtp_no_starttls` | EHLO without `STARTTLS` (high when `AUTH` is offered in clear) | protocols | CWE-319 | info / medium / medium | H | enable STARTTLS; offer AUTH only after TLS |
| `mail_plaintext` | POP3/IMAP without `STLS`/`STARTTLS` | protocols | CWE-319 | info / medium / medium | H | enable TLS (993/995) and disable plain ports |
| `db_no_tls` | Postgres `SSLRequest` → `N`; MySQL greeting without SSL flag | protocols | CWE-319 | info / medium / high | H | enable TLS on the database; `sslmode=require` |
| `http_login_plaintext` | password form served over `http://` | protocols | CWE-319 | info / high / high | H | serve the site over HTTPS only |
| `http_no_https_redirect` | port 80 and 443 both serve, `/` on 80 is not a redirect to https | protocols | CWE-319 | — / low / low | H | redirect all HTTP to HTTPS |
| `hsts_missing` | public HTTPS root without `Strict-Transport-Security` | protocols | CWE-319 | — / — / low | H | add HSTS |
| `tls_legacy_protocol` | TLS 1.0 or 1.1 offered | protocols | CWE-757 | info / medium / medium | H | allow TLS 1.2+ only |
| `tls_weak_cipher` | RC4/3DES/NULL/EXPORT/anon accepted | protocols | CWE-327 | low / high / high | H | use a modern cipher profile (Mozilla "intermediate") |
| `tls_no_forward_secrecy` | static-RSA accepted | protocols | CWE-327 | info / low / low | H | prefer ECDHE suites only |
| `tls_cert_expired` | expired (not yet valid → medium) | protocols | CWE-298 | info / medium / high | H | renew; automate with ACME |
| `tls_cert_expiring` | < 14 days medium, < 30 days low | protocols | CWE-298 | info / low / medium | H | renew now; automate |
| `tls_cert_self_signed` | self-signed leaf | protocols | CWE-295 | info / low / medium | H | use a CA-issued certificate (Let's Encrypt; a local CA for LAN devices) |
| `tls_cert_untrusted` | chain does not verify (not self-signed) | protocols | CWE-295 | info / low / medium | H | serve the full chain |
| `tls_hostname_mismatch` | name/IP not in SAN | protocols | CWE-297 | info / medium / medium | H | issue the certificate for this name |
| `tls_weak_key` | RSA < 2048 / EC < 256 (RSA < 1024 → high) | protocols | CWE-326 | info / medium / medium | H | re-issue with RSA 2048+/P-256 |
| `tls_sha1_signature` | SHA-1 signed leaf | protocols | CWE-328 | info / medium / medium | H | re-issue with SHA-256 |
| `api_docs_public` | OpenAPI JSON, Swagger UI, ReDoc 200 | api_auth | CWE-200 | info / low / medium | H | disable docs in production or put them behind auth |
| `graphql_explorer_public` | GraphiQL/Playground/Apollo sandbox on GET | api_auth | CWE-200 | info / low / medium | H | disable the explorer in production |
| `admin_api_unauth` | `/api/users`, `/api/admin` 200 JSON with user-like keys | api_auth | CWE-306 | low / high / high | L | require auth on every API route (the code scan's route check shows which) |
| `no_rate_limit_observed` | §6.6 `not_observed` | rate_limit | CWE-307 | low / medium / medium | L | add a limiter on login (slowapi, express-rate-limit, django-axes) |
| `rate_limit_present` | §6.6 `limited` / `headers_only` | rate_limit | CWE-307 | info / info / info | H (M headers) | none — evidence that a limit exists |

"—" means the rule does not fire in that scope. The DoS category never receives a network
finding (anti-goal): its coverage is `n/a` / `not_applicable` with the network copy "VibeScan
never load-tests a device; DoS risks are checked in your code".

### 8.3 Finding fields

`category`, `rule_id`, `severity` = `severity_static`, `confidence`, `cwe`, `owasp` from
`CATEGORY_META`; `title` from a per-rule template (`"Redis on 192.168.1.20:6379 answers without
a password"`); `file`, `line_start`, `line_end` = NULL; `context` = `[]`; `snippet` = one
evidence line, ≤ 200 chars (`"192.168.1.20:6379 redis → +PONG"`) so the existing `q` search
finds hosts and ports; `evidence` = `{kind:"network", location:"<host>:<port><path>",
target_key, host, ip, port, scheme, path, method, status, service, product, version, banner,
headers:{server, x_powered_by, hsts}, tls:{grade, version, cipher, cert:{…}}, bind, process,
observed:[…], probe}` (absent keys omitted); `remediation` = `remediation/<name>.md` (first
paragraph "why", the rest "fix", the shape `remediation.dart` already splits), with
`{host}`, `{port}`, `{service}`, `{keys}` placeholders filled and escaped.

### 8.4 Persistence, fingerprints and carry-forward (`persist.py`, M5-owned)

`persist_drafts` cannot be used: its exact-duplicate key `(tool, rule, file, lines)` collapses
every file-less row of one rule into one, and its v2 fingerprint hashes file + lines (§4).
`app/findings/**` is M3's, so M5 writes its rows itself with the same columns
`persist_drafts` writes, in one transaction, and announces them with
`ScanEvents.findings(inserted)` (`StoredFinding` imported, not changed).

If the foundation lands M6's subject-keyed `persist_subject_drafts` (§13.8), M5 uses it with
subject `"<target_key>:<port><path>"` and the fingerprint below is replaced by F8's; the
carry-forward rules stay.

- **Fingerprint**: `"net1:" + sha256("\x1f".join(("net1", rule_id, target_key, port or "",
  path or "", discriminator)))[:32]`. `target_key` = the normalised typed host (a DHCP address
  change of `nas.local` keeps identity) or `this_machine/<exposed|loopback>`; `discriminator` is
  empty except for consolidated rows. Unique per scan by construction (one row per rule × port ×
  path); a clash appends `.x<n>` like `store.py` does.
- **Carry-forward** (`carry.py`): the previous `done` scan of the same project (§10.3: one
  project per network target) — exact fingerprint match copies `status` and
  `status_changed_at` for `CARRY_STATUSES`; a previous `open`/`confirmed` row with no match gets
  `resolved_at = now` only when its category `ran` in this scan **and** its port was probed
  again by the phase that produced the rule (a skipped TLS phase proves nothing about a
  certificate). `summary.carry = {previous_scan_id, carried, resolved}` (M2's key shape).

## 9. Job design (`job.py`, `plugin.py`)

### 9.1 Kind, key and registration

- Job kind **`network_scan`**, key = the scan id (so `POST /cancel`, `DELETE`, bulk delete and
  R29's `request_cancel(scan_id)` work unchanged). Registered by `app.network.plugin.register()`
  (`register_job_kind("network_scan", run_network_scan)`), loaded through `PLUGIN_MODULES`
  (foundation appends `app.network.plugin`, §13.3). The function is **async** and runs on the app
  loop; every database call goes through `asyncio.to_thread`.
- The API queues it with `runner.submit("network_scan", scan_id)` (FIFO, not priority).
- No after-summary hooks run for network scans (no AI); `ai_options_json` stays off and
  `ScanOut.ai` is null. `scans.mode = "network"` (product spec §6 vocabulary), so M4's
  `SUPPORTED_MODES` check already refuses Re-run AI (`422 unsupported_mode`).

### 9.2 Phases and progress (`scans.phase`, bands for `ScanEvents.band`)

| Phase | Band | Units for `ProgressBand.at(done/total)` |
|---|---|---|
| `queued` | 0 | — |
| `net_resolve` | 0–3 | 1 (re-validation of the pin, §5.3) |
| `net_listeners` | 3–6 | 1 (this machine only; skipped otherwise) |
| `net_ports` | 6–40 | ports × targets |
| `net_services` | 40–55 | banner + §6.4 exchanges |
| `net_http` | 55–75 | planned HTTP requests |
| `net_tls` | 75–90 | planned handshakes |
| `net_ratelimit` | 90–95 | 20 (only when requested) |
| `summary` | 95–99 | — |
| `done` | 100 | `ScanEvents.done()` only (R15) |

Phase values are prefixed `net_` so they never collide with the code pipeline's `kPhaseOrder`
or M4's `ai_` event phases. Each phase writes one plain `info` event when it starts and one
result line when it ends (`"Ports: 7 open, 48 closed, 2 filtered"`); probes write `egress`
events (§3.4), not plain ones.

### 9.3 Run sequence

1. Load the scan; gone, or status not `queued` (cancelled while waiting) → return.
2. Conditional `UPDATE … SET status='running', started_at=now WHERE status='queued'`; zero rows →
   return. `events = ScanEvents(sf, scan_id)`.
3. Re-check `network_off` / `network_enabled`; off → `failed`, "Network checks are turned off
   in Settings" (hint names the toggle).
4. Re-validate the pin (§5.3 step 4) and build the plan (targets, ports, probes, caps by scope).
5. `async with netpolicy.grant(scan_id, kind="network", ips=plan.ips, ports=plan.ports,
   caps=plan.caps, cancel=ctx.cancel, sink=egress_sink) as g:` run the phases in order inside
   `asyncio.timeout(180)`. Within a phase, units run as tasks bounded by the grant's semaphore.
6. Timeout → the remaining units and phases are skipped, warn event "time limit reached",
   affected categories `partial` (`time_limit`); the scan still completes.
7. Map → drafts → `persist.write(...)` → `carry.apply(...)` → `compute_summary(rows, coverage,
   extra)` (pure, from `app.findings.scoring`) plus `coverage_reasons`, `by_status`,
   `carry`, `network` (counts) → one transaction writes `findings` (already), `summary_json`,
   `network_json`, `diagnostics_json.network` → `events.done("Network check finished: …")`.

### 9.4 Cancel, shutdown, failure (same outcomes as a code scan)

| When | User cancel / kill switch | `SHUTDOWN` | Exception |
|---|---|---|---|
| queued | `/cancel` finishes it `cancelled` at once (existing) | `mark_interrupted` → `failed` | — |
| running | grant closes sockets, `ScanCancelled` at the next await (≤ 1 s); `cancelled`, findings deleted, event "Stopped by you" (kill switch: "Network checks were turned off") | `failed` with `INTERRUPTED_TEXT` | `failed`, findings deleted, error event; foundation's crash handler also covers a raise that escapes (§13.3) |
| summary committed | too late: `done` (R11 analogue) | `done` | — |

### 9.5 Coverage for network scans

`categories_json = ["exposure","protocols","api_auth","rate_limit","dos"]`; the other seven
categories are absent from `coverage` (they are code checks; the results shell says "network
check: 5 categories").

| Category | `ran` | `partial` (reason) | `skipped` (reason) | `n/a` |
|---|---|---|---|---|
| exposure | ports phase finished for every target | `cap_reached`, `time_limit` | `target_unreachable` | — |
| protocols | banners and TLS ran | `tls_probe_limited`, `cap_reached`, `time_limit` | `probe_off` (banners and TLS both off) | — |
| api_auth | HTTP probe ran on ≥ 1 service | `cap_reached`, `time_limit` | `probe_off`, `no_http_service` | — |
| rate_limit | §6.6 finished (`limited`, `headers_only`, `not_observed`) | `stopped` → `server_errors` | `probe_off`, `no_http_service`, `no_login_page` | — |
| dos | — | — | — | `not_applicable` |

`target_unreachable`: no open port and ≥ 90 % of ports `filtered` (the device is off or drops
everything) → every category `skipped`, so `summary.incomplete = true` and the grade is withheld
("not graded: nothing answered"), never an A. Zero open ports with mostly `closed` answers is a
real, clean result (`ran`).

### 9.6 Concurrency with code scans and AI

One worker, one job at a time (contract): a network scan waits behind a running code scan and
vice versa; the AI priority lane (R32) runs before a queued network scan; `ScanOut.waiting_for`
shows `{kind: "network_scan", scan_id, display_name}` for scans queued behind it. The 180 s wall
clock starts when the job starts, not when it was queued. Two network scans of the same
`target_key` cannot be queued at once (`409 conflict`, §10.2).

### 9.7 `network_json` (stored, ≤ 256 KiB; truncated per target with `truncated: true`)

```
{ "version": 1,
  "target": {mode, label, host, ip, scope},
  "probes": {banners, http, tls, rate_limit}, "custom_ports": [...],
  "caps": {concurrency, connections, http, tls, wall_s},
  "local_tls": {legacy_versions: bool, weak_ciphers: bool},
  "listeners_source": "psutil" | "netstat" | null,
  "targets": [ { "ip", "label", "reachable": bool,
                 "counts": {open, closed, filtered},
                 "ports": [ { "port", "state", "service", "product", "version", "banner",
                              "bind": "all" | "loopback" | null, "process",
                              "scheme": "http" | "https" | null,
                              "http": {status, server, title, paths: [{path, method, status, class, signature}]},
                              "tls": {grade, versions: {tls1_3, tls1_2, tls1_1, tls1_0},
                                      negotiated: {version, cipher}, weak: {broken, static_rsa},
                                      cert: {subject, issuer, sans, not_before, not_after, days_left,
                                             key, sig_hash, self_signed, trusted, name_ok}},
                              "finding_fps": [...] } ] } ],
  "rate_limit": {path, outcome, requests, first_429_at, headers: [...]} | null,
  "egress": {connections, handshakes, http_requests, dns_lookups, bytes_out, bytes_in, denied},
  "timings": {<phase>: seconds} }
```
`tls.versions.*` ∈ `offered | not_offered | unavailable | not_tested`.

## 10. API and contract additions (all additive)

### 10.1 `POST /api/scans` with `kind: "network"`

The foundation makes the body a kind-discriminated union (`kind` absent → `"code"`, so every
existing client keeps working, §13.2). The network member, defined by the foundation in
`api/schemas.py` with exactly these fields, validated semantically by M5's `gate.validate`:

```python
class NetworkTargetThisMachine(BaseModel):        # extra="forbid"
    mode: Literal["this_machine"]

class NetworkTargetHost(BaseModel):               # extra="forbid"
    mode: Literal["host"]
    host: StrictStr = Field(min_length=1, max_length=255)
    retyped: StrictStr = Field(min_length=1, max_length=255)

class NetworkProbesIn(BaseModel):                 # extra="forbid"
    banners: StrictBool = True
    http: StrictBool = True
    tls: StrictBool = True
    rate_limit: StrictBool = False

class NetworkScanCreateIn(BaseModel):             # extra="forbid"
    kind: Literal["network"]
    target: NetworkTargetThisMachine | NetworkTargetHost = Field(discriminator="mode")
    attest: StrictBool                            # must be true
    attest_wording: StrictStr                     # must equal the server's current version ("net-v1")
    public_confirmed: StrictBool = False
    probes: NetworkProbesIn = Field(default_factory=NetworkProbesIn)
    custom_ports: list[StrictInt] = Field(default_factory=list, max_length=20)   # 1..65535, unique
    project_id: str | None = Field(default=None, min_length=1, max_length=64)
```

`202 {scan_id}`. Order of checks (each first failure wins): worker running (`503
worker_unavailable`) → `network_off` / `network_enabled` (`403 network_disabled`) → `attest` true
(`403 attestation_required`) → `attest_wording` current (`409 attestation_outdated`, hint
"Reload the page") → syntax (`422 invalid_target`, `422 target_mismatch`, `422
validation_error` for ports) → classification by name (`403 target_forbidden`, `403
third_party_target`, `403 hosted_platform`) → resolution (`422 target_unresolved`) →
classification of every address (same codes) → public: allow-list (`403 public_not_allowed`),
then `public_confirmed` (`409 public_confirmation_required`; the message names the
resolved IP, e.g. "nas.example.com is a public address (203.0.113.5)", which the dialog shows) → no queued/running network scan of the
same `target_key` (`409 conflict`). Then one transaction: project (§10.3), `scans` row
(`kind="network"`, `mode="network"`, `categories_json`, `target_json`, `status="queued"`),
`attestations` row; then `runner.submit("network_scan", scan_id)`.

`target_json` = `{mode, label, host, target_key, ip, ips, scope, resolved_at,
probes, custom_ports}` (host mode: `ips` = all resolved addresses, `ip` = the pinned one).

### 10.2 New error codes (M5)

`network_disabled`, `attestation_required`, `attestation_outdated`, `invalid_target`,
`target_mismatch`, `target_forbidden`, `third_party_target`, `hosted_platform`,
`target_unresolved`, `public_not_allowed`, `public_confirmation_required`, `target_changed`
(job-time, `error_text` only). Every one has a plain-language `hint` (§5).

### 10.3 Projects and display name

A network scan joins the project named `"<label> (network)"` (`"This computer (network)"`,
`"nas.local (network)"`) through the existing `resolve_project(s, name, project_id)`, so
history, sparkline, rename and merge work, carry-forward finds the previous scan of the same
target, and a network project never silently merges with a code project of the same name.
`ScanOut.display_name` = `target_json.label` for non-code scans (foundation serializer).

### 10.4 Network policy and helpers (`app/api/network.py`, M5, optional router)

```
GET  /api/network/policy
  200 {enabled: bool, hard_off: bool,
       wording: {version: "net-v1", text: str, public_text: str},
       allowlist: [str], caps: {<scope>: {concurrency, connections, http, tls, wall_s}},
       ports: [{port, service, family}], never_send_ports: [int],
       local_tls: {legacy_versions: bool | null, weak_ciphers: bool | null}}

GET  /api/network/self                    # no egress: psutil only
  200 {label: "This computer", addresses: [{ip, interface}], listeners: int,
       listeners_source: "psutil" | "netstat" | null}

POST   /api/network/allowlist   body {host: str, confirm: true}  (extra="forbid")
  200 {allowlist: [str]}   | 422 invalid_target | 403 target_forbidden | third_party_target |
                             hosted_platform | 409 conflict (50 entries max) | 422 confirmation_required
DELETE /api/network/allowlist/{host}
  200 {allowlist: [str]}   | 404 not_found
```

### 10.5 Results

```
GET /api/scans/{scan_id}/network
  200 NetworkResultOut = network_json (§9.7) + {attestation: {wording_version, created_at, scope,
      public_confirmed}} + per port "finding_ids": [int] (resolved from finding_fps)
  404 not_found | 409 not_a_network_scan (kind != "network")

GET /api/scans/{scan_id}/egress?offset=0&limit=200 (≤ 1000)
  200 {total: int, items: [{ts, host, ip, port, purpose, outcome, ms, message}]}   oldest first
```

Findings use the existing endpoints unchanged (`GET /api/scans/{id}/findings` with all filters,
`GET/PATCH /api/findings/{id}`, bulk by rule). `source=network` is a valid `source` filter value
(foundation adds `network`/`emailauth` to the allowed list if it is closed).

### 10.6 Events

`type = 'egress'` rows (`phase` = the current `net_*` phase, `level` info, warn for `denied` /
cap reached, `message` per §3.4, `progress_pct` NULL; `file` = `"<ip>:<port>"` so the
column needs no DDL). They are excluded from R39's plain bucket; `GET /api/scans/{id}`
returns the last 20 of them as a fourth bucket (foundation, §13.4); `/diagnostics` and
`/egress` return all.

### 10.7 `ScanOut` additions (foundation adds the fields; defaults keep old responses valid)

`kind: str = "code"`, `target: dict | None = None` (`target_json` minus `ips`/`probes`),
`network: dict | None = None` (= `summary.network` counts: `{targets, open_ports, services,
http_services, tls_ports, worst_tls_grade, exposed_consoles}`; the full table stays behind
§10.5 so scan lists stay small).

### 10.8 Settings and health

- Stored setting `network_enabled: bool` (default `true`) in `SettingsOut`/`SettingsPatch`
  (foundation); setting it to false calls `netpolicy.kill_all("disabled")` after the commit.
  `network_allowlist` is stored but **not** in `SettingsOut` (it is served by §10.4).
- `Settings.network_off: bool = False` (`VIBESCAN_NETWORK_OFF`) and test-only
  `Settings.network_test_slots: str | None` (`"6379=54321,443=54322"`, honoured **only** for
  loopback targets; validator: ports 1–65535), both foundation-owned in `config.py`.
- `/api/health` gains a nullable `network` block, M5-owned and block-scoped like R27:
  `{enabled, hard_off, legacy_tls_testable: bool | null}`.

## 11. Frontend (`frontend/lib/features/network/**`, M5)

Files: `network_api.dart` (calls on the shared `ApiClient`, like `ai_api.dart`),
`network_models.dart` (`NetworkPolicy`, `NetworkSelf`, `NetworkResult`, `TargetRow`, `PortRow`,
`TlsInfo`, hand-written `fromJson`), `network_copy.dart` (phase labels, coverage reason copy,
error copy, rule titles for the pattern explainer), `network_scan_form.dart`,
`network_steps.dart`, `targets_ports_section.dart`, `tls_grade_chip.dart`,
`network_settings_card.dart`, `network_providers.dart`.

### 11.1 New scan → Network form (plugged into the foundation's kind switcher)

The switcher (Code / Network / Email, foundation) shows `NetworkScanForm` for Network.

1. **What to check** — two large choice cards:
   - **This computer** (default). Sub-line from `GET /api/network/self`: "192.168.1.14 ·
     127.0.0.1 · 9 programs listening". One button: **Check this computer**.
   - **Another device or server**. Host field ("IP address or name, e.g. 192.168.1.20 or
     nas.local"), then **Type it again** (paste blocked in this field via a custom
     `contextMenuBuilder` and a `Shortcuts` override; the point is a deliberate act). Live
     syntax check with the §5.2 hints; a mismatch shows under the second field.
2. **Checks** — switches with one-line explanations: Service greetings (on), Web pages and
   admin tools (on), Encryption (TLS) (on), Login rate-limit check (off; "sends up to 20 page
   requests to one login page, half a second apart"). Disclosure "More ports" → chips input for
   ≤ 20 extra ports; never-send ports show "connect only".
3. **Ownership** — the server's wording (§3.1) in a bordered panel with the checkbox; the
   Start button stays disabled until it is ticked (and, for a host, both fields match).
   A footnote: "Your antivirus may mention a port scan — that is this check."
4. **Start** → `POST /api/scans`. `409 public_confirmation_required` → the public dialog
   (§3.1), resend with `public_confirmed: true`. `403 public_not_allowed` → inline card with
   **Add to allowed servers** (opens the Settings card's add dialog pre-filled). Other errors →
   the existing error card with `message` + `hint`. `403 network_disabled` → card linking to
   Settings. Success → `/scans/<id>`.

The checkbox and confirmations are never pre-filled or remembered between scans.

### 11.2 Waiting screen

The foundation's waiting screen asks the kind for its step list; M5 provides
`kNetworkScanPhases = [queued, net_resolve, net_listeners?, net_ports, net_services, net_http,
net_tls, net_ratelimit?, summary, done]` (optional steps only when they apply) with labels
"Finding the device", "Listening programs", "Ports", "Services", "Web pages", "Encryption",
"Login rate limit", "Summary". Under the step list: a live **Connections** line ("84
connections · limit 400") and the last 8 `egress` events in monospace
(`192.168.1.20:5432 open 12 ms`). The Cancel button reads **Stop now** and states "stops
within a second". The sonar loader is reused; no new animation.

### 11.3 Results (inside the foundation's non-code results shell)

Header: target label, scope chip (**This computer** / **Local network** / **Internet**),
"checked <relative time> · you confirmed ownership <time>", grade ring and severity tiles
(shared widgets). Then M5's **Targets & ports** section, then the shared finding list.

**Targets & ports** (`targets_ports_section.dart`, data from `GET /api/scans/{id}/network`):
one card per target (this-machine scans: "This computer — reachable from your network" for
exposed binds and "Only this computer" for loopback binds). Table columns: **Port**, **State**
(open / closed count / filtered count collapsed into a footer line), **Service**,
**Product / version**, **TLS** (`TlsGradeChip`: A green, B amber, C orange, F red, ? grey; a
"?" suffix with tooltip "old TLS versions could not be tested on this computer"),
**Issues** (count, tap filters the finding list to that port). Expanding a row shows: bind and
process (this machine), banner, HTTP pages found (path, status, class), certificate facts,
rate-limit outcome. URLs are rendered as **copyable monospace text with a copy button**, never
as links and never auto-opened. Narrow layout (< 451 px): one card per port instead of a
table.

Finding rows for `source_tool = "network"` show `evidence.location` where code rows show
`file:line` (foundation's `findingLocation()` helper, §13.5), the family icon for the service,
and the existing why/fix split of `remediation`. No code view, no AI controls.

### 11.4 Status vocabulary for network scans

Same `ScanState` enum and tiles (`core/status.dart` unchanged); kind-specific copy from
`network_copy.dart` through the foundation's copy hook:

| State | Label | Reason line |
|---|---|---|
| issues | "Exposed services found" | "<n> issues on <target>" |
| clean | "Nothing exposed found" | "<open> open ports checked; no issues" — never "secure" |
| nothingScanned | "Nothing answered" | "<target> did not answer on any checked port — it may be off, or a firewall drops connections" |
| failed | "Check stopped" | `error` (e.g. "Network checks are turned off in Settings") |
| cancelled | "Stopped by you" | — |
| running | "Checking <target>" | current step label |

Coverage reason copy (M5): `probe_off` "turned off for this check", `no_http_service` "no web
service answered", `no_login_page` "no login page found", `target_unreachable` "the device did
not answer", `cap_reached` "connection limit reached", `time_limit` "time limit reached",
`tls_probe_limited` "old TLS versions could not be tested on this computer", `server_errors`
"stopped because the server returned errors", `not_applicable` (dos, network scans only)
"VibeScan never load-tests a device".

### 11.5 Dashboard, scan lists, projects, settings

- Recent scans and project lists show a network icon and the target label for `kind ==
  "network"` (foundation row widget reads `kind`; M5 supplies the icon/label mapping).
- **Settings → Network** card (`network_settings_card.dart`): "Allow network checks" switch
  (`network_enabled`; disabled with the env explanation when `hard_off`), **Allowed servers**
  list for public hosts (add dialog with the §5.5 confirmation checkbox, remove button), the
  caps as read-only text, and "Legacy TLS testing on this computer: available / not available".
- Pattern explainer entries for the `vibescan.net.*` rules (titles + one-paragraph
  explanations in `network_copy.dart`); `core/explainers.dart` is not edited.

## 12. Seams with M3 and M6 (binding for the three lanes)

Order: the foundation task (§13) lands first on the planning branch; then M3, M5 and M6 branch
from that commit and run in parallel; the lane that merges later rebases. A need not listed in
§13 is a contract amendment landed before a lane uses it.

### 12.1 Ownership

| Area | M5 owns | M5 reads, never edits | Owned elsewhere |
|---|---|---|---|
| Backend package | `app/network/**` (incl. `third_party.txt`, `remediation/*.md`, `persist.py`, `carry.py`, `plugin.py`) | `app/netpolicy.py`, `app/attest.py` (foundation) | `app/email/**` (M6); `app/findings/**`, `jobs/pipeline.py`, `app/analyzers/**` (M3) |
| API | `app/api/network.py` (added to `OPTIONAL_ROUTER_MODULES` by the foundation); the `network` block of `/api/health` | `api/scans.py` create dispatch, `api/schemas.py` network models, `api/serializers.py` (foundation) | M3: routes endpoints; M6: email endpoints |
| Jobs | the `network_scan` job function | `jobs/hooks.py`, `jobs/runner.py`, `jobs/events.py` | foundation edits them once; afterwards M3 (pipeline) |
| Findings | its own rows (`source_tool = "network"`), their fingerprints and carry-forward | `findings/scoring.compute_summary`, `findings/categories.CATEGORY_META`, `findings/statuses`, `findings/store.StoredFinding` (import only) | M3 (dedupe, scoring weights, coverage of code scans) |
| Frontend | `features/network/**` | `core/models.dart`, `core/api_client.dart`, `core/status.dart`, the kind switcher, the results shell, the waiting screen (foundation) | M3: results Routes section and code results page; M6: `features/email/**` |
| Tests | `tests/unit/network/**`, `tests/integration/test_network_*.py`, `tests/fakes/netbox.py`, `tests/fakes/tls_certs.py` | `tests/conftest.py` (foundation adds the netpolicy reset fixture) | — |
| Scripts | the `--network` step of `scripts/smoke_test.py` (one function + one flag, block-scoped) | — | — |

M5 never changes `SCHEMA_VERSION`, `migrations.py`, `db/models.py`, `jobs/pipeline.py` or
`app/findings/**`. It does not commit `backend/static/web/**` (R37: one bundle rebuild after the
merges).

### 12.2 Seams with M3

- **Results page**: M3's Routes section lives on the *code* results page; M5's Targets & ports
  lives in the *non-code* shell. Neither edits the other's section; the shell picks sections by
  `kind`.
- **Findings code**: M3 may change dedupe, v2 fingerprints, scoring and carry-forward for code
  scans. M5 depends only on `compute_summary(findings, coverage, extra) -> dict` (signature kept
  by M2's contract) and `CATEGORY_META`; M3 keeps both signatures. If M3 changes scoring
  weights, network grades follow automatically — intended.
- **Phases and bands**: M3 uses `analyzers` (80–84, reserved by the M2/M4 contract); M5 uses
  only `net_*` phases in its own job. No shared band table.
- **Categories**: M3's analyzers emit `rate_limit`/`exposure`/`protocols`/`api_auth` findings
  from code; network findings use the same category ids but separate rule ids
  (`vibescan.net.*`) and `source_tool`, so neither merges into the other. A future
  "code + network" correlation is backlog.
- **Explainers/families**: M3 may extend `core/families.dart`; M5's rule copy stays in
  `features/network/network_copy.dart`.

### 12.3 Seams with M6

- **`netpolicy`** is shared: M5 uses TCP/TLS connect grants; M6 uses DNS-query grants
  (`netpolicy.dns_grant(...)`, `ledger.record(kind="dns", …)`). Neither edits it after the
  foundation; a change is an amendment.
- **Attestation**: M5 writes `attestations` rows with `kind = "network"`. M6's live DNS mode is
  gated by `allow_dns_live` (product spec) and, if M6 decides so, an attestation row of its own
  kind; the table and helper are shared, the wording is per kind.
- **Kind switcher and results shell**: M5 fills the Network slot, M6 the Email slot; the shell
  is the foundation's.
- **Events**: both log outbound traffic as `type='egress'` rows (M6: `purpose = "dns"`,
  `file = "<resolver>:53"`); the waiting-screen egress tail is a shared widget from the
  foundation, fed by either lane.
- **Coverage reason codes**: M5's codes (§9.5) and M6's codes are disjoint and both listed in
  the contract; copy lives in each lane's `*_copy.dart`.
- **Job kinds**: `network_scan` (M5) and `email_scan` (M6), both "scan-row kinds" (§13.3).

## 13. Shared schema needs and shared modules (for the foundation task)

### 13.1 Schema v4 (`SCHEMA_VERSION = 4`, `_v3_to_v4`, `MIGRATABLE_FROM = (1, 2, 3)`)

| # | DDL | ORM |
|---|---|---|
| 1 | `ALTER TABLE scans ADD COLUMN kind VARCHAR DEFAULT 'code' NOT NULL` | `kind: Mapped[str] = mapped_column(default="code", server_default="code")` |
| 2 | `ALTER TABLE scans ADD COLUMN target_json VARCHAR DEFAULT '{}' NOT NULL` | `target_json: Mapped[str] = mapped_column(default="{}", server_default="{}")` |
| 3 | `CREATE INDEX IF NOT EXISTS ix_scans_kind_created ON scans (kind, created_at)` | `Index("ix_scans_kind_created", "kind", "created_at")` |
| 4 | new table `attestations` (ORM only, `create_all`, R12 style) | below |

```python
class Attestation(Base):                 # attestations
    __tablename__ = "attestations"
    __table_args__ = (Index("ix_attestations_target", "kind", "target_key", "created_at"),)
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[str | None] = mapped_column(ForeignKey("scans.id", ondelete="SET NULL"))
    kind: Mapped[str]                    # network | email (M6, optional)
    target_key: Mapped[str]
    target_label: Mapped[str]
    ip: Mapped[str | None]
    scope: Mapped[str]                   # loopback | private | public | n/a
    wording_version: Mapped[str]
    wording_sha256: Mapped[str]
    retyped: Mapped[bool] = mapped_column(default=False)
    public_confirmed: Mapped[bool] = mapped_column(default=False)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
```

`scans.network_json` already exists (v1) and is reused; M6 decides whether it needs an
`email_json` column — if so it is part of this same v4 step. Deletes: the scan purge paths
(`_delete`, `purge_scans`) set `attestations.scan_id = NULL` explicitly before deleting scans
(the FK does it too; explicit keeps the order obvious, like the v3 deletion order). Migration
tests as FN-01 (fresh v4 == v1→v4 == v2→v4 == v3→v4).

### 13.2 Scan kinds in the API (foundation)

- `api/schemas.py`: `CodeScanCreateIn` (today's `ScanCreateIn`, plus `kind: Literal["code"] =
  "code"`; the old name stays as an alias), `NetworkScanCreateIn` (§10.1 verbatim),
  `EmailScanCreateIn` (M6's fields), and `ScanCreateBody = Annotated[CodeScanCreateIn |
  NetworkScanCreateIn | EmailScanCreateIn, Discriminator(_kind_or_code)]` where the callable
  returns `body.get("kind", "code")` so a body without `kind` is a code scan.
- `api/scans.py::create_scan` dispatches by `kind` to a registry
  `register_scan_kind(kind, create_fn)` (in `app/jobs/hooks.py` next to the job-kind registry);
  `create_fn(sf, settings, runner, body) -> scan_id` is M5's `gate.create_network_scan`. Shared
  envelope steps live in the foundation helper `app/attest.py`: `require_attestation(body,
  wording)`, `record_attestation(s, …)`, `kill_switch_check(settings, app_settings, kind)`.
- `ScanOut` gains `kind`, `target`, `network` (§10.7); `serializers.scan_to_out` fills
  `display_name` from `target_json.label` when `upload_id` is null and `kind != "code"`.
- `_waiting_for` resolves `display_name` for scan-row kinds through the same rule.
- `source` filter values include `network` and `emailauth`.
- `stats`/`projects`: unchanged code; network scans join projects (§10.3) and are counted like
  any scan (latest done scan per project).
- Error codes of §10.2 are listed in the contract; the frontend falls back to `message` +
  `hint` for unknown codes (existing behaviour).

### 13.3 Jobs (foundation)

- `PLUGIN_MODULES += ("app.network.plugin", "app.email.plugin")`;
  `OPTIONAL_ROUTER_MODULES += ("app.api.network", "app.api.email")` (missing modules skipped,
  existing rule), so the foundation merges before either lane exists.
- `SCAN_ROW_KINDS = frozenset({"scan", "network_scan", "email_scan"})`: `job_scan_id(kind,
  key)` returns `key` for each; the runner's crash path (`_mark_crashed`, R42) runs for any
  scan-row kind whose function raised; `mark_interrupted` already covers every unfinished scan
  row.
- `JobContext` unchanged; network/email job functions receive `(key, ctx)`.

### 13.4 Events (foundation)

- Event `type = 'egress'` (no DDL; columns `type`, `file`, `message`, `phase`, `level`).
- R39 window gets a fourth bucket: last 20 `egress` events; the plain bucket excludes them
  (`type IS NULL` already does).
- `ScanEvents.egress(records: Sequence[EgressRecord]) -> int`: inserts a batch in one
  transaction (no caps: every connection is kept), never changes `scan.phase`. M5 and M6 call
  it from their grant sinks.

### 13.5 Frontend (foundation)

- `core/models.dart`: `ScanSummary.kind` (default `'code'`), `.target` (`ScanTarget {mode,
  label, host, ip, scope}`), `.network` (`Map<String,Object?>`); `ScanEvent.type == 'egress'`
  passes through with `file` as the address.
- `features/scan_new/`: a kind switcher (SegmentedButton Code / Network / Email) and a registry
  `kScanKinds: Map<String, ScanKindSpec>` with `{label, icon, form: WidgetBuilder,
  steps: List<StepSpec> Function(ScanSummary), resultsSections: List<Widget> Function(ScanSummary),
  stateCopy: StateCopy Function(ScanSummary), coverageCopy: String? Function(String code)}`;
  M5 registers `network` from `features/network/network_kind.dart` (one line in the registry
  file is the only shared edit).
- Waiting screen: picks `steps` by `kind`; a shared `EgressTail` widget (last N egress events).
- Results: a non-code shell route (same `/scans/:id/findings` path, chooses by `kind`) with
  header, grade ring, severity tiles, the kind's sections, then the existing finding list.
- `findingLocation(Finding f)`: `file:line` for code rows, else `evidence.location`, else
  "no file" (today's text). Used by finding rows and detail.
- Dashboard/project rows: icon + label by `kind` from the registry.

### 13.6 `app/netpolicy.py` — what M5 needs (foundation owns the file)

```python
Scope = Literal["loopback", "private", "public"]
def classify_ip(ip: str) -> Scope | Literal["forbidden", "link_local"]     # §5.4 ranges

@dataclass(frozen=True)
class Caps:                                  # values of §3.3, CAPS[scope]
    concurrency: int; min_interval_s: float; connect_timeout_s: float
    max_connections: int; max_http: int; max_tls: int; max_dns: int; wall_s: float

@dataclass(frozen=True)
class EgressRecord:
    ts: datetime; scan_id: str | None; kind: Literal["tcp", "tls", "http", "dns", "resolve"]
    host: str; ip: str | None; port: int | None; purpose: str
    outcome: str        # open|refused|timeout|unreachable|ok|error|denied|closed_by_policy
    ms: int | None; bytes_out: int; bytes_in: int; message: str

class EgressDenied(Exception):               # .code: no_grant | ip_not_granted |
    code: str                                #   port_not_granted | cap_reached | killed | cancelled

class Grant:                                 # one per job; bound to a contextvar while active
    scan_id: str; kind: str; ips: frozenset[str]; ports: frozenset[int] | None; caps: Caps
    def remaining(self, what: Literal["connections", "http", "tls", "dns"]) -> int
    def count(self, what: str) -> None       # raises EgressDenied("cap_reached") past the cap
    def record(self, rec: EgressRecord) -> None   # buffered; flushed to the sink every 0.5 s
    def check(self) -> None                  # raises cancelled/killed; called by the helpers

@asynccontextmanager
async def grant(scan_id: str, *, kind: str, ips: Iterable[str], ports: Iterable[int] | None,
                caps: Caps, cancel: CancelToken,
                sink: Callable[[list[EgressRecord]], None]) -> AsyncIterator[Grant]
    # on exit: closes every tracked writer, final flush; a watcher task polls cancel every
    # 250 ms and closes writers at once when set

async def open_connection(ip: str, port: int, *, purpose: str,
                          ssl: ssl.SSLContext | None = None, server_hostname: str | None = None,
                          timeout: float | None = None, read_cap: int | None = None
                          ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]
    # current grant required; ip/port granted; semaphore (caps.concurrency) + spacing;
    # counts a connection (and a TLS handshake when ssl is set); records open/refused/timeout;
    # the writer is tracked so cancel/kill closes it; bytes counted through a wrapper

async def resolve(host: str, *, timeout: float = 5.0) -> list[str]
    # getaddrinfo in a thread; needs a grant (or resolve_only()); recorded as kind="resolve"

@asynccontextmanager
async def resolve_only(purpose: str) -> AsyncIterator[list[EgressRecord]]
    # API-time gate: allows resolve() only; yields the records so the caller can attach them
    # to the scan's events once the row exists

def kill_all(reason: str) -> int             # every live grant: killed, writers closed
def live_grants() -> list[tuple[str, str]]   # (kind, scan_id), for /api/health and tests
def totals() -> dict[str, int]               # process-wide counters since start
def reset_for_tests() -> None                # autouse fixture in tests/conftest.py
```

M6's DNS needs (`dns_grant`, `record(kind="dns")`) are the foundation's business with M6 and
must not change the signatures above.

### 13.7 Settings, dependencies, vocabularies (foundation)

- Stored settings: `network_enabled: True`, `network_allowlist: []` in `SETTINGS_DEFAULTS`;
  `network_enabled` in `SettingsOut`/`SettingsPatch` (StrictBool, not nullable); after a PATCH
  that sets it false, `netpolicy.kill_all("disabled")`.
- `Settings`: `network_off: bool = False`, `network_test_slots: str | None = None` (validator
  `^\d{1,5}=\d{1,5}(,\d{1,5}=\d{1,5})*$`).
- `pyproject.toml` + `uv.lock`: `cryptography`, `publicsuffixlist`, `h11` (explicit), plus
  M6's `dnspython`; the PSL snapshot is the package's bundled one (no download at runtime).
- Vocabularies added to the contract: `scans.kind` (`code | network | email`), `scans.mode`
  value `network`, phases `net_resolve | net_listeners | net_ports | net_services | net_http |
  net_tls | net_ratelimit`, event type `egress`, coverage reason codes `probe_off`,
  `no_http_service`, `no_login_page`, `target_unreachable`, `cap_reached`, `time_limit`,
  `tls_probe_limited`, `server_errors`, the error codes of §10.2, job kinds `network_scan`
  and `email_scan`.

### 13.8 Reconciliation with the M6 spec's foundation list (written in parallel)

The M6 spec (`2026-11-04-vibescan-m6-email-module-design.md` §13, items F1–F16) proposes the
same foundation with different names. **M5 needs the semantics above, not these names**; where
M6's shape covers them M5 adopts it, and the foundation contract picks one spelling:

| Topic | M6 proposal | M5 position |
|---|---|---|
| Scan-kind registry | `app/scankinds.py` `ScanKind(..., requires_retype, statement_id, validate, …)` | adopt; M5 registers `network` with `requires_retype=True` for host targets only (this machine: no retype), its `validate` = `gate.validate` |
| Attestation body | `attestation: {owned: Literal[True], retyped}` | adopt instead of `attest`/`target.retyped`; keep `attest_wording` (or `statement_id`) so a stale page gets `409 attestation_outdated`; `public_confirmed` stays a network field |
| `attestation_required` status | `422` | either; M5 prefers `403` (a refusal, not a typo) but accepts `422` |
| `attestations` table | `statement_id`, `statement`, `subjects_json`, `retyped`, `ON DELETE CASCADE` | adopt, **plus** nullable `scope`, `ip`, `public_confirmed` (or inside `subjects_json`), and M5 asks for `SET NULL` so the record outlives deleted results (§3.2); CASCADE is acceptable if the owner prefers "delete means delete" |
| Persistence | F8 `persist_subject_drafts` (`evidence["subject"]`, fingerprint `s:` + sha1(tool, rule, subject)) | adopt: subject = `"<target_key>:<port><path>"`; M5 then drops its own `persist.py` writer (§8.4) and keeps only `carry.py` |
| Crash handling | F3 `register_job_kind(kind, fn, *, owns_scan=True)` | adopt instead of `SCAN_ROW_KINDS` |
| Projects / stats | F7 filters projects, stats, carry-forward lookups to `kind='code'` | acceptable: M5's carry-forward then finds the previous scan by `target_json.target_key` + `kind='network'` instead of the project, and §10.3's "<target> (network)" project becomes optional (owner call, §16 item 7) |
| `netpolicy` | `OutboundBudget(purpose, allowed: Destination set, max_ops, max_wall_s, concurrency, cancel, events, opt_in)` + `permit(dest)` + `Permit.outcome`; `forbid_real_sockets` fixture | adopt as the base. M5 additionally needs: (a) per-class caps (connections, HTTP requests, TLS handshakes) — one budget per class is fine; (b) `min_interval_s` spacing; (c) a TCP/TLS stream opener inside a permit that tracks writers and closes them on cancel/kill within 1 s; (d) a process-wide `kill_all(reason)`; (e) `resolve_only` for the API-time pin (§5.3). M6 marks the file "M5 owns afterwards, append-only": M5 accepts that and will add (a)–(e) as its own blocks if the foundation does not |
| Egress events | plain events, `phase = purpose` (F6: window unchanged) | M5 needs `type='egress'` + its own window bucket (§13.4): a network scan writes hundreds of connection lines and would push the phase log out of the 50-event plain window; M6 may keep plain events or use the same type |
| Frontend slots | F12 `scanKindForms`, `nonCodeSteps[kind]`, `nonCodeResults[kind]`, `ScanSummary.kind/.target`, `RiskSummary.raw` | adopt (equivalent to §13.5); M5 still needs `findingLocation()` and the egress tail |
| Coverage codes, error codes, plugin wiring, dependencies | F13–F16 | merge both lists (§13.7 adds M5's) |

## 14. Testing

No test ever touches a real external host or a real resolver. An autouse fixture in
`tests/unit/network/` and `tests/integration/test_network_*.py` replaces `netpolicy`'s resolver
with a table and fails the test on any connect to an address other than `127.0.0.1` / `::1`.

### 14.1 Fake servers (`tests/fakes/netbox.py`, `tests/fakes/tls_certs.py`)

asyncio servers on `127.0.0.1` with ephemeral ports (`port=0`), started and stopped per test or
per module, each recording what it received (so tests can assert *what VibeScan sent*):

| Fake | Behaviour |
|---|---|
| `ssh` | sends `SSH-2.0-OpenSSH_9.6\r\n` |
| `ftp` | `220 fake ftpd`; `FEAT` → list without `AUTH TLS`; `QUIT` → `221` (asserts no `USER`) |
| `smtp` | `220`; `EHLO` → `250-AUTH PLAIN` without `STARTTLS`; `QUIT` |
| `telnet` | sends `IAC DO ECHO` + `login: ` (asserts VibeScan wrote nothing) |
| `redis_open` / `redis_auth` | `PING` → `+PONG` / `-NOAUTH Authentication required.` (asserts only `PING`) |
| `memcached` | `version` → `VERSION 1.6.21` |
| `postgres` | `SSLRequest` → `N` |
| `docker` | `/_ping` → `OK`, `/version` JSON |
| `http_app` | routes: `/` with a password form, `/.env` (`JWT_SECRET=…\nDATABASE_URL=…`), `/.git/HEAD`, `/actuator/env`, `/phpmyadmin/` login page, `/docs` Swagger UI, `/openapi.json`, `/graphql` Playground, `/metrics`, `/login` (no limit), everything else 404; asserts methods ⊆ {GET, HEAD} and no query strings |
| `http_spa` | 200 `index.html` for every path (canary test: zero exposure findings) |
| `http_limited` | `/login` → 429 after the 5th request, with `Retry-After` |
| `http_flaky` | `/login` → 500 on the 3rd request (probe stops; asserts ≤ 3 requests) |
| `tls_*` | certificates generated at session start with `cryptography`: valid (test CA, trusted by injecting the CA into the probe's context), self-signed, expired, expiring in 7 days, wrong hostname, RSA-1024, SHA-1 signed (if the library still signs it; else skipped with a reason); a TLS-1.2-only server; a server offering legacy versions only when the local OpenSSL can (else the test asserts `unavailable`) |
| `slow` | accepts and never answers (banner timeout, connection cap tests) |

Port numbers: the probe plan uses fixed ports (6379, 443, …); tests inject
`slots={6379: <ephemeral>, …}` through `NetScanPlan` (unit) or `VIBESCAN_NETWORK_TEST_SLOTS`
(integration through the API; honoured only for loopback targets, §10.8).

### 14.2 Unit tests (`tests/unit/network/`)

- `gate`: the §5.2/§5.4 tables row by row (URL, `host:port`, CIDR, range, IDN, trailing dot,
  254 chars, bidi, `0.0.0.0`, `224.0.0.1`, `169.254.169.254`, `metadata.google.internal`,
  `fe80::1`, `google.com`, `www.github.com`, `foo.vercel.app`, `user.github.io`, `8.8.8.8`,
  `localhost`, `10.0.0.5`, `100.100.1.1`, `203.0.113.5` with/without allow-list and
  confirmation); a name resolving to one private and one link-local address is refused; pin =
  first IPv4.
- `third_party.txt`: every entry is a registrable domain under the ICANN section.
- `netpolicy` (foundation tests, extended by M5 for its usage): deny without grant; deny other
  IP/port; concurrency never above 8 (fake server counts simultaneous connections) and 4 for
  public caps; spacing; connection/HTTP/TLS caps → `cap_reached`; cancel closes all sockets
  and returns within 1 s; `kill_all` likewise; every attempt recorded with host:port and
  outcome; sink batches.
- `tcp_scan`: open/closed/filtered; loopback timeout → closed; unreachable after 3.
- `banners`/`conversations`: each fake → parsed facts; exact bytes sent match §6.4 (and nothing
  for speaks-first services before their banner).
- `http_probe`/`consoles`: fingerprints, SPA canary, redirect not followed, header/body caps
  (a 10 MiB body is cut at 64 KiB), `.env` values never present in `network_json`, findings
  or events (grep every stored string for the fake secret).
- `tls_check`: each certificate fake → facts and grade; capability detection reports
  `unavailable` correctly when legacy contexts cannot be built (monkeypatched).
- `ratelimit`: `limited` at 5, `not_observed` after exactly 20, stop on 500, spacing ≥ 500 ms
  (fake clock), never `POST`.
- `mapper`: every rule row of §8.2 in each scope column; fingerprints stable across runs and
  across an IP change of the same `target_key`; consolidated loopback row.
- `local`: fake `psutil` listeners/interfaces → targets and binds; `AccessDenied` → netstat
  fallback parser on a captured macOS sample.
- `persist`/`carry`: rows written with `file` NULL and distinct fingerprints; statuses carried;
  `resolved_at` only for re-probed ports.

### 14.3 Integration tests (`tests/integration/test_network_*.py`, real app + worker)

- API: every §10.2 error with its envelope; `X-VibeScan` and `Sec-Fetch-Site` rules apply
  (cross-site POST → 403); attestation row written with the wording hash; `409 conflict` for a
  duplicate target; `network_enabled=false` → 403 and a running scan cancelled.
- Full network scan through the API against the vulnerable box (§15).
- Cancel mid-ports phase → `cancelled` within 1 s, no findings, all fake sockets closed.
- Shutdown mid-scan → `failed` with `INTERRUPTED_TEXT`.
- Queueing: a code scan submitted during a network scan waits (`waiting_for.kind ==
  "network_scan"`), then runs.
- `GET /api/scans/{id}/network` and `/egress` shapes; R39 window plus egress bucket.

### 14.4 Egress discipline tests

- **Code scan makes no connection**: run a Full code scan of `flask-vibe` with
  `socket.socket.connect`, `connect_ex`, `socket.getaddrinfo` and the event loop's
  `sock_connect`/`create_connection` wrapped to record non-loopback targets; assert none and
  `netpolicy.totals()` unchanged, `live_grants()` empty throughout.
- **Import boundary**: a test walks `app/` and fails if any module outside `app/network/`,
  `app/email/`, `app/netpolicy.py` and `app/api/network.py` imports `app.netpolicy`'s connect
  helpers, or if any module under `app/network/` imports `socket.create_connection`,
  `asyncio.open_connection`, `httpx` or `urllib.request`.
- The existing `smoke_test.py --check-egress` stays green (code scan only).

### 14.5 Windows CI

- Runs on `windows-latest` like every backend test. Closed loopback ports answer slowly on
  Windows (§3.7): tests use the loopback-timeout-is-closed rule and generous per-test timeouts
  (30 s), never wall-clock assertions tighter than 2× the cap.
- Bind fakes to `127.0.0.1` only (no firewall prompt on the runner); IPv6 tests skip when `::1`
  is unavailable.
- TLS legacy tests assert `unavailable` or `offered/not_offered`, whichever the runner's
  OpenSSL supports, never a fixed answer.
- psutil on Windows needs no admin for `net_connections`; the test uses the fake anyway.

### 14.6 Smoke (`scripts/smoke_test.py --network`, opt-in)

Starts the backend on a free port, runs a **this machine** scan with attestation, waits for
`done`, asserts the backend's own port appears in `listeners_loopback` as INFO and no
CRITICAL/HIGH finding mentions it. Not run by `setup.*` (§3.7); `doctor.py --check-network`
wraps it for the brother.

### 14.7 Frontend (CI only; widget tests with a fake `ApiClient`)

Form: Start disabled until the box is ticked; retype mismatch message; paste blocked in the
retype field; public dialog on 409 and resend; allow-list card on 403; never-send port hint.
Waiting screen: network step list, egress tail, Stop now. Results: targets table from a fixture,
TLS chips (A/B/C/F/?/"B?"), copy button present and no `Link`/`url_launcher` call for
discovered URLs, narrow layout cards. Status copy per §11.4.

## 15. Acceptance

### 15.1 The vulnerable box (automated, CI on ubuntu + windows)

`tests/fakes/netbox.py::VulnerableBox` starts, on `127.0.0.1` ephemeral ports, the fakes
`ssh`, `ftp`, `smtp`, `telnet`, `redis_open`, `memcached`, `postgres`, `docker`, `http_app`,
`http_limited` (as a second web port) and `tls_expired_selfsigned` (HTTPS), and returns the slot
map. `python -m tests.fakes.netbox --serve` runs it in the foreground for a manual demo.

`test_network_acceptance.py` (API, real worker, `VIBESCAN_NETWORK_TEST_SLOTS` = the slot map,
target `{"mode":"host","host":"127.0.0.1","retyped":"127.0.0.1"}`, `probes.rate_limit=true`):

1. `202`, then `done` within 60 s; phases seen in order; progress monotonic, 100 only at done.
2. Findings include at least: `datastore_no_auth` (redis, memcached), `container_api_exposed`,
   `telnet_exposed`, `ftp_plaintext`, `smtp_no_starttls`, `db_no_tls`, `secret_file_exposed`,
   `source_repo_exposed`, `debug_endpoint_exposed`, `admin_console_exposed`, `api_docs_public`,
   `graphql_explorer_public`, `metrics_exposed`, `tls_cert_expired`, `tls_cert_self_signed`,
   `rate_limit_present` (on `http_limited`) or `no_rate_limit_observed` (on `http_app`,
   whichever the candidate rule picks — the test pins the candidate). Severities follow the
   **loopback** column, so the test also runs the mapper over the same observations with
   scope `private` and asserts the private-column severities (one scan, two views).
3. Every finding: `source_tool == "network"`, `rule_id` starts `vibescan.net.`, `file` null,
   `evidence.location` set, non-empty `remediation`, category in the §8.2 table; no
   finding or stored string contains the fake `.env` secret value.
4. `network_json.targets[0].ports` lists every fake with the right `service`; the HTTPS port's
   `tls.grade == "F"`; closed ports only counted.
5. Every `egress` event targets `127.0.0.1`; their count equals `network_json.egress.connections
   + http_requests + …` as defined; ≤ the caps; the fakes' logs show only §6.4/§6.5 bytes
   (no `USER`, `AUTH`, `POST`, query strings, introspection).
6. A rescan carries a `false_positive` status set on the first scan's `version_disclosed` row;
   after stopping the Redis fake and rescanning, the old `datastore_no_auth` row has
   `resolved_at` set.
7. Cancel test and kill-switch test (§14.3) pass; `smoke_test.py --check-egress` passes.

### 15.2 Manual acceptance (dev Mac and the Windows PC)

1. Product spec §19.6: a **this machine** scan lists the VibeScan port and Ollama 11434 as
   loopback INFO and nothing exposed on a clean machine; `POST /api/scans` for host
   `127.0.0.1` without `attest` → `403 attestation_required`.
2. Start `python -m http.server 8000 --bind 0.0.0.0` in a folder with a `.env` → a this-machine
   scan reports `listener_all_interfaces`/`secret_file_exposed` on the LAN address with the
   Private-column severity; rebinding to `127.0.0.1` and rescanning resolves it.
3. A LAN device the owner has (router, NAS): host scan with retype; Targets & ports shows its
   admin page and TLS grade; nothing else on the LAN is touched (egress list).
4. `google.com`, `myapp.vercel.app`, `169.254.169.254` → refused with the §5.4 copy; a public
   VPS of the owner's → `public_not_allowed`, then allowed after adding it in Settings, with the
   public dialog.
5. Windows: no firewall prompt; Defender stays quiet or logs a low-severity alert the README
   explains; `VIBESCAN_NETWORK_OFF=1` disables the form and the API.

## 16. Left to the builder, and the author's calls

**Left to the builder** (decide while implementing; record the decision in the plan):

- The exact `ssl.SSLError.reason` values that separate "local library cannot offer TLS 1.0/1.1
  or RC4/3DES" from "server refused" on the uv-managed CPython for Windows x64 and macOS arm64
  (§7.2); whether `@SECLEVEL=0` is needed and honoured.
- The macOS `netstat -an -p tcp` parser details and whether `lsof` is a better fallback.
- Fingerprint regexes and title lists per console (§6.5), kept as data tables in `consoles.py`.
- The ~80 entries of `third_party.txt` and the virtual-adapter name patterns (§5.6).
- The remediation wording per rule (why/fix split; Windows-first commands, e.g.
  `--host 127.0.0.1`, firewall notes).
- Whether `GET /` for a port in the web family is preceded by a TLS attempt or follows a
  plain-HTTP failure (latency vs. connection count), within the caps.
- Whether `certifi` plus the system store is enough for the trust check on all three OSes.
- Layout details of Targets & ports and the network form within the design-pass system.

**Author's calls the owner may overrule**:

1. `POST /api/scans` with `kind: "network"` instead of product spec §7's `/api/network-scans`.
2. Concurrency 8 (public 4) and 57 curated ports instead of 100/200 and ~100 ports.
3. Public targets need a Settings allow-list entry **and** a per-scan confirmation; LAN targets
   need only the attestation + retype.
4. Hosting platforms (PSL private section) and ~80 big third-party domains are refused, even
   if the user attests.
5. The rate-limit probe is opt-in, `GET`-only, ≤ 20 requests, and reports "not observed" at
   LOW confidence rather than claiming login is unlimited.
6. Best-effort TLS 1.0/1.1 and weak-cipher handshakes (product spec said none in v1), reported
   `unavailable` when the local OpenSSL cannot offer them.
7. Network scans join a project named `"<target> (network)"` (history and carry-forward) rather
   than staying project-less.
8. M5 does not use M3's `persist_drafts` (it collapses file-less rows): it uses the
   foundation's subject-keyed writer if M6's F8 lands, else its own `persist.py` (§8.4, §13.8).
9. Every connection is logged as an event (hundreds per scan) rather than a summary line.
10. Network kill switch defaults to **on** (network checks allowed); hard-off by env var only.

## 17. Backlog (not in M5)

- LAN discovery / CIDR sweeps with a per-device attestation list.
- A web-only check for sites on hosting platforms (TLS, headers, exposed paths; no port scan).
- UDP probes (SNMP `public`, mDNS, NTP, DNS open resolver) — needs a careful non-amplifying
  design.
- Offline CVE matching by product/version from banners.
- AI explanations of network findings (needs a non-code grounding model).
- Cookie flag checks (`Secure`, `HttpOnly`, `SameSite`) on observed `Set-Cookie`.
- Windows Firewall rule inspection to raise/lower confidence of `exposed_bind` findings.
- Correlating code findings with network findings ("the Redis without a password in
  `docker-compose.yml` is reachable on 192.168.1.20:6379").
- Scheduled re-checks and a "what changed since last time" view.
- SARIF/Markdown export of network findings (with M7's exports).
- IPv6 hostnames resolving to several families: scan both families of one host.
- `smoke_test.py --network` in CI on Windows once the runner's Defender behaviour is known.
