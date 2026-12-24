# VibeScan M6 — Email authentication module (pasted records, live DNS opt-in, domain harvesting)

Date: 2026-11-04. Status: draft for approval. Written from the approved product spec
`docs/superpowers/specs/2026-10-16-vibescan-design.md` (§2 "Email checks", §6, §7, §9 row 12,
§12, §14, §18 M6, §19.7, §20, §21) and what is on `main` v0.3.0 (`d1ca880`, M2 + M4 merged).
The owner skipped the brainstorm; every call below is the author's and the ones most worth
overruling are listed in §16. M6 is built **in parallel with M3** (route intelligence) and
**M5** (network module), after one shared FOUNDATION task; §12 and §13 are the seams and are
binding for M6. Where this document and the product spec differ, this document says so and
gives the reason (summary in §3.1).

## 1. Intent and why

Vibe-coded apps send mail: password resets, magic links, receipts. When the sending domain has
no SPF, a permissive SPF (`+all`, `?all`), no DMARC or `p=none`, or a weak/missing DKIM key,
anyone can send convincing mail "from" that domain to the app's own users. That is the
spear-phishing exposure in product spec §9 row 12, and it is invisible in the source code: it
lives in DNS.

The owner's brother is not a mail administrator. He needs VibeScan to:

1. **Find the domain** his app sends from (it is in `.env.example`, `settings.py`, a
   nodemailer `from:`), without him knowing what to look for.
2. **Check it offline by default**: he pastes what `nslookup` (Windows), `dig` or his DNS
   host's control panel shows, and VibeScan explains each record line by line.
3. **Optionally look it up live**, but only after he has turned on the Settings toggle that
   already exists (`allow_dns_live`, off by default), and only for domains he typed or
   clicked, with every query visible in the scan log.
4. **Say what is wrong and exactly what to publish instead**, in the same Why / Fix shape as
   every other VibeScan finding.

Why in-house parsers (product spec §12, unchanged): `checkdmarc` always resolves live and has
no DKIM key checks; we need the same rules over pasted text and over live answers, with no
network in tests. The grammars are small (RFC 7208, 7489, 6376, 8461, 8460).

## 2. Goals, non-goals, anti-goals

**Goals**
1. A new scan kind `email` started from New scan (or from a code scan's results) with:
   domain(s), mode (paste records / live lookup, with the opt-in state shown), and the shared
   ownership attestation.
2. **Pasted mode** parses SPF, DMARC, DKIM (per selector), MX, MTA-STS (TXT and an optional
   pasted policy file), TLS-RPT and BIMI from bare values, `dig`, Windows `nslookup`,
   PowerShell `Resolve-DnsName` output, or a raw email header block; it never sends a packet.
3. **Live mode** resolves the same records through the system resolver, capped (§6), with
   every query logged as a scan event and recorded in diagnostics, through the shared egress
   policy module `app/netpolicy.py` (shared with M5).
4. Findings in category `email_auth`, `source_tool = "email"`, rule ids
   `vibescan.email.<name>`, with fixed severities, confidences and exact remediation text
   (§8); per-record "explained" cards on the results page.
5. **Domain harvesting** on every code scan: candidate sending domains from code and config
   land in `scans.summary.email_domains` with file/line evidence; no lookup ever happens
   because of harvesting. The code-scan results page offers "Check email authentication for
   example.com", which opens the email form prefilled.
6. Everything testable in CI with no real DNS: pure parsers with vectors, and live mode against
   a fake UDP/TCP DNS server on `127.0.0.1` (§14), on ubuntu and windows-latest.

**Non-goals**
- No HTTPS fetch of the MTA-STS policy file, the BIMI SVG or the VMC certificate (that would be
  HTTP egress; the policy file can be pasted instead).
- No DNSSEC validation, no ARC chain verification, no DMARC aggregate-report (XML) parsing.
- No resolution of `a`/`mx` SPF mechanism targets to IPs and no connection to MX hosts
  (STARTTLS on port 25 is network-module territory, M5).
- No sending of test mail, no SMTP of any kind.
- No AI on email findings (M4 spec non-goal; AI jobs keep `unsupported_mode` for non-code
  scans).
- No code-level email rules (`email-header-injection`, `password-reset-link-from-host-header`,
  `smtp-credentials-hardcoded` from product spec §9 row 12): those are Semgrep custom rules and
  belong to M3's custom-rule set or the backlog (§17); M6 changes nothing in code scans except
  harvesting.
- No public-suffix-list download (§7.4).

**Anti-goals** (failure even if it "works")
- **A DNS query without the opt-in.** Any packet to a resolver while `allow_dns_live` is false,
  from any code path (pasted mode, harvesting, preview, health, Settings). Enforced at create,
  at job start, and on every query by `netpolicy` (§6.2).
- **Querying a domain the user did not name.** Harvested domains are suggestions only. Live
  mode queries exactly: the named domains, fixed sub-names of them (`_dmarc.`, `<selector>._domainkey.`,
  `_mta-sts.`, `_smtp._tls.`, `default._bimi.`), and names the named domain's *own published
  records* point to (SPF `include:`/`redirect=` targets, the DMARC organisational domain,
  external DMARC report authorisation), each capped and logged. Nothing else.
- **A misleading "pass".** A record that was not pasted is "not checked", never "missing" and
  never "fine". An include that could not be followed is "unverified", never counted as
  compliant. A lookup that timed out or got SERVFAIL is "lookup failed", never "missing". Any
  of these makes `email_auth` coverage `partial`, and the verdict says which records were not
  checked.
- **Rendering record text as anything but text.** DNS answers and pasted text are untrusted:
  escaped, length-capped, never turned into links (the BIMI `l=` URL is shown as text).

## 3. Constraints

- **Offline by default.** `allow_dns_live` default `false` (already in
  `SETTINGS_DEFAULTS`, `backend/app/db/settings_store.py:16-25`). Pasted mode, preview and
  harvesting open no socket. The egress smoke (§14.5) proves it.
- **Stdlib first, one small dependency.** Parsers, DKIM key-size reading (a minimal DER
  reader, §5.4) and harvesting are stdlib only. Live mode adds `dnspython` (§6.1). No
  `publicsuffixlist`, no `cryptography` import (it is only a transitive lock entry today).
- **Python 3.13 / FastAPI / SQLAlchemy / pydantic as pinned.** Async job on the app loop
  (`hooks.register_job_kind` accepts async functions, `runner.py`).
- **Single worker, one job at a time** (contract R9/R32): an email scan is a queued job like a
  scan; it is short (pasted: < 1 s; live: ≤ 60 s wall).
- **Windows 10/11 first.** The brother will paste Windows `nslookup` or PowerShell output; the
  parser must accept both (§5.1). UDP on Windows reports ICMP port-unreachable as
  `ConnectionResetError` on the next receive (§6.6).
- **No schema change in M6 tasks.** `SCHEMA_VERSION`, `migrations.py`, `db/models.py` and
  `jobs/pipeline.py` are not edited by M6; everything M6 needs from them is in §13 (FOUNDATION).
- **Loopback API rules unchanged**: `LocalOnlyMiddleware` (`backend/app/security.py:63-115`),
  `X-VibeScan: 1` on every POST, the `{error:{code,message,hint}}` envelope
  (`backend/app/errors.py`), additive API only, ISO-8601 UTC `Z` timestamps.
- **Gates at every commit**: `cd backend && uv run pytest -q`, `uv run ruff check .`,
  `uv run ruff check ../scripts`, `uv run ruff format --check .`; Flutter analyze + tests in
  CI; line length 100.

### 3.1 Deviations from the product spec (and why)

| Product spec | M6 | Why |
|---|---|---|
| §7 `POST /api/email-auth`, synchronous `200 {findings[]}` | `POST /api/scans` with `kind: "email"` → `202 {scan_id}`, a queued `email_scan` job | One creation path for all scan kinds (aligned with M5), history in the scans list, cancel, the query log as scan events, the same results page and exports. A pasted check still finishes in well under a second. |
| §6/interface contract `source_tool = emailauth` | `source_tool = "email"` | Owner brief; matches `network` for M5 and the rule prefix `vibescan.email.`. No code uses `emailauth` today (grep clean). Vocabulary amendment in §13. |
| §12 `dns.asyncresolver`, system resolver | `dns.asyncquery.udp/tcp` sent directly to the discovered system nameservers, absolute names only | `Resolver.resolve` applies the search list (`example` could become `example.corp.lan`), retries on its own schedule and can't be routed through `netpolicy` per packet. |
| §9 `publicsuffixlist` | Built-in short multi-label suffix list + "last two labels" heuristic (§7.4) | No new dependency for a suggestion; the user can edit the domain in the form. |
| §12 `load_der_public_key` | Stdlib DER reader for RSA `SubjectPublicKeyInfo` / PKCS#1 (§5.4) | `cryptography` is not a direct dependency; reading a modulus length is ~60 lines. |
| §12 DKIM empty `p=` → HIGH | HIGH only when no other tested selector has a usable key; INFO otherwise | A revoked old selector next to a working one is correct key rotation, not a hole. |
| §12 8 concurrent queries, `timeout=3`, `lifetime=8`, 60 s | Same numbers, plus per-scan and per-domain query caps (§6.3) | Caps make the worst case countable and testable. |

## 4. What exists already (main @ `d1ca880`, v0.3.0)

Backend
- `backend/app/db/settings_store.py:16-25` `SETTINGS_DEFAULTS["allow_dns_live"] = False`;
  `read_settings()` merges stored rows over defaults. `backend/app/api/schemas.py:177-196`
  `SettingsOut.allow_dns_live: bool`, `SettingsPatch.allow_dns_live: StrictBool | None`
  (non-nullable in PATCH). `GET/PATCH /api/settings` (`backend/app/api/system.py:110-127`).
  Nothing reads the setting yet.
- `backend/app/findings/categories.py:22` `Category.email_auth`; `:107-111` its meta
  ("Spear-phishing exposure (SPF/DKIM/DMARC)", `A05:2021`, order 12); `:148-151`
  `NO_SEMGREP_RULES` includes `email_auth`.
- `backend/app/findings/coverage.py:77-79` code scans always report `email_auth` as
  `n/a` / `not_applicable`; frontend copy `frontend/lib/core/status.dart:86`
  `'not_applicable': 'not applicable to uploads'`.
- `backend/app/ai/schemas.py:40,68` already list `email_auth` (CWE-290) for the AI review
  vocabulary; M6 does not touch AI.
- `backend/app/db/models.py:81-105` `Scan` has `mode` (free string; the interface contract
  vocabulary already lists `email`), nullable `upload_id`, `network_json` (unused), no `kind`,
  no `target_json`. `Finding.file/line_*` are nullable.
- `backend/app/findings/store.py:81` `persist_drafts` exact-dedupes on
  `(source_tool, rule_id, file, line_start, line_end)` (`dedupe.py:55-65`): with `file = None`
  two different domains' `spf.missing` would collapse into one row. M6 therefore needs the
  subject-keyed persistence in §13 (F8).
- `backend/app/jobs/hooks.py` registries: `register_after_summary`, `register_job_kind`
  (sync or async `JobFn(key, JobContext)`), `register_on_startup`, `load_plugins()` over
  `PLUGIN_MODULES = ("app.ai.plugin",)`; `job_scan_id(kind, key)` maps only `scan` and
  `ai_run`. `backend/app/jobs/runner.py:51-81` `mark_interrupted()` fails every queued/running
  scan row whatever started it and deletes its findings; `_mark_crashed` only runs for `scan`.
- `backend/app/jobs/events.py` `ScanEvents(sf, scan_id)`: `log`, `progress`, `band`,
  `diagnostic`, `done`; monotonic, clamped to 99 until `done()`.
- `backend/app/jobs/pipeline.py:345-366` `_phase_inventory` → `build_inventory(ws.src)`
  (`backend/app/intake/inventory.py:148-174`, `FileInfo` rows with language and skip reason;
  no text kept). Pipeline and inventory are M3's in this round.
- `backend/app/projects/stats.py:17-22` dashboard numbers use "each project's latest done
  scan"; email scans must not become that scan (§13 F7).
- `scripts/smoke_test.py` `--check-egress` (stdlib): starts the backend with a loopback proxy
  sink for scanner children and fails on any connection. It cannot see in-process UDP; §14.5
  adds a UDP sink.

Frontend (`frontend/lib/`)
- `features/settings/settings_page.dart:874-886` the DNS tile, key `settings-dns`: title
  "Allow live DNS lookups", subtitle "Sends DNS queries for domains found in your code to your
  resolver. Off by default; nothing else leaves this machine." The subtitle is wrong twice once
  M6 ships (lookups are only for domains you start a check for; M5 network scans also send
  traffic). §11.6 replaces it.
- `core/models.dart:825,838` `allowDnsLive` in the settings model.
- `features/scan_new/new_scan_page.dart` is upload-only (Full / Targeted segmented control);
  `features/results/results_page.dart` renders verdict row, count tiles, segment switcher,
  grouped finding rows (`finding_row.dart` Why / Fix boxes from `core/remediation.dart`
  `splitRemediation`: first paragraph = why, rest = fix, trailing `See: <url>` = safe link).
- Routes (`app.dart:24-81`): `/scan/new`, `/scans/:id`, `/scans/:id/findings[/:fid]`,
  `/settings`, …

## 5. Record parsers (`backend/app/email/`, pure, stdlib only)

All parsers are pure functions over `str`, never raise on bad input (they return a parse
result with `errors`), and are bounded: input text ≤ 64 KiB, ≤ 500 lines, ≤ 50 records per
scan, one record value ≤ 4096 chars (longer → `truncated` state, rule
`spf.too_long`/`*.malformed` as applicable, nothing else evaluated). Every loop over terms or
tags is capped at 64 items.

### 5.0 Shared shapes (`email/model.py`)

```python
RecordType = Literal["spf", "dmarc", "dkim", "mx", "mta_sts", "mta_sts_policy", "tls_rpt", "bimi"]
RecordState = Literal["found", "missing", "not_provided", "lookup_failed", "unverified",
                      "truncated", "refused"]
Source = Literal["pasted", "dig", "nslookup", "powershell", "header", "declared_absent", "live"]

@dataclass(frozen=True)
class RecordObs:                 # one observation of one DNS name/type
    type: RecordType
    name: str                    # absolute owner name, lower-case, no trailing dot
    state: RecordState
    source: Source
    values: tuple[str, ...]      # TXT strings already joined per RR; MX as "pref host"
    selector: str | None = None  # dkim only
    note: str | None = None      # e.g. "cut off by PowerShell", "SERVFAIL"

@dataclass(frozen=True)
class Issue:                     # what evaluate.py emits; rules.py turns it into a FindingDraft
    rule: str                    # "spf.all_pass" (prefix "vibescan.email." added later)
    domain: str
    record: RecordType
    name: str                    # owner name the issue is about
    params: Mapping[str, str]    # template values, each ≤ 120 chars, controls stripped
    raw: str                     # the record text (≤ 400 chars) or "(no record at <name>)"
    confidence: Literal["high", "medium", "low"]
```

`missing` is only ever produced from *evidence of absence*: a live NXDOMAIN / NOERROR-no-data,
a pasted `dig` with `status: NXDOMAIN` or `ANSWER: 0`, `nslookup` "Non-existent domain" /
"No answer", or the user's explicit "There is no such record" toggle (`declared_absent`).
A record type with none of those is `not_provided`.

### 5.1 Pasted input (`email/paste.py`)

`parse_paste(text, domains) -> PasteResult{records: list[RecordObs], headers: HeaderFacts | None,
unattributed: list[str], warnings: list[str]}`. Line endings normalised to `\n`; a BOM and
NULs are removed; lines are classified in this order (first match wins), each recogniser
consuming its continuation lines:

1. **dig answer / zone line**: `^(?P<name>[A-Za-z0-9_.*-]+\.?)\s+(?:\d+\s+)?(?:IN\s+)?(?P<type>TXT|SPF|MX|CNAME)\s+(?P<rdata>.+)$`
   (case-insensitive). TXT rdata is one or more `"…"` character-strings, joined **with no
   separator** (RFC 7208 §3.3), decoding `\"`, `\\` and `\DDD`. A `(`…`)` multi-line zone
   value is joined until the closing paren. MX rdata `"<pref> <host>"`.
2. **dig header / question**: `;; ->>HEADER<<- … status: (?P<status>\w+)` and `;; flags: … ANSWER: (?P<n>\d+)`
   with the following `;; QUESTION SECTION:` line `;(?P<name>\S+)\s+IN\s+(?P<type>TXT|MX)`.
   `NXDOMAIN`, or `NOERROR` with `ANSWER: 0`, makes that name/type `missing` (source `dig`);
   `SERVFAIL`/`REFUSED` makes it `lookup_failed`.
3. **Windows `nslookup`**: a line `^(?P<name>\S+)\s+text\s*=\s*$` followed (after blank lines)
   by one or more indented `"…"` lines (one TXT RR per indented block; strings concatenated);
   `^(?P<name>\S+)\s+MX preference = (?P<pref>\d+), mail exchanger = (?P<host>\S+)$`;
   `\*\*\* .* can't find (?P<name>\S+): Non-existent domain` → `missing`;
   `\*\*\* No (?:text|mail exchanger) \(\w+\) records available for (?P<name>\S+)` and
   `\*\*\* .* can't find (?P<name>\S+): No answer` → `missing`; `Server:` / `Address:` /
   `Non-authoritative answer:` lines are skipped. (`nslookup` without `-type=txt` prints only
   addresses: the preview warns "Run nslookup -type=txt <name>".)
4. **PowerShell `Resolve-DnsName`** table: header `Name\s+Type\s+TTL\s+Section\s+Strings`, the
   dashes line, then rows `(?P<name>\S+)\s+TXT\s+\d+\s+Answer\s+\{(?P<s>.*)\}`; the `Strings`
   column is a comma-joined list of strings, joined with no separator. A row ending in `...}`
   or `…}` was cut off by the console: state `truncated`, note "cut off by PowerShell", warning
   "Run Resolve-DnsName <name> -Type TXT | Select-Object -ExpandProperty Strings". The
   `-ExpandProperty Strings` output (bare strings, one per line) falls to rule 6. MX rows
   `(?P<name>\S+)\s+MX\s+\d+\s+Answer\s+(?P<host>\S+)\s+(?P<pref>\d+)`.
5. **Email header block**: a run of lines matching `^(Authentication-Results|ARC-Authentication-Results|Received-SPF|DKIM-Signature|From|Return-Path|Sender):\s`
   with folded continuations (leading space/tab). Parsed by `email/headers.py` (§5.7). Other
   header lines inside the block are skipped.
6. **Bare value** starting (case-insensitive, after optional `"` quoting) with `v=spf1`,
   `v=DMARC1`, `v=DKIM1` or `k=rsa;`/`k=ed25519;`/`p=` (DKIM without `v=`), `v=STSv1`,
   `v=TLSRPTv1`, `v=BIMI1`, or an MTA-STS policy file (a `version: STSv1` line followed by
   `key: value` lines). A bare value continues over the next non-blank lines that do not start a
   new recognisable record (DKIM `p=` often wraps). Optional owner prefix:
   `(?P<name>[A-Za-z0-9_.-]+)\s*[:=]?\s+"?v=` (`selector1._domainkey.example.com "v=DKIM1; …"`).
7. Anything else: ignored, counted in `warnings` ("3 lines were not recognised").

**Attribution.** An owner name ending in one of the scan's domains is attributed to that domain;
the record type is derived from the name and value: apex TXT `v=spf1` → `spf`;
`_dmarc.<d>` → `dmarc`; `<sel>._domainkey.<d>` → `dkim` with `selector = sel`;
`_mta-sts.<d>` → `mta_sts`; `_smtp._tls.<d>` → `tls_rpt`; `<sel>._bimi.<d>` → `bimi`; apex
MX → `mx`. A name outside every scan domain is kept only when it is an SPF include/redirect
target referenced by an attributed record (so a user can paste the include chain); otherwise
it goes to `unattributed`. A bare value without an owner name is attributed by its prefix to
the scan's only domain; with two or more domains it is `unattributed` and the create request
fails `422 paste_unattributed` ("Some records do not say which domain they belong to. Paste
dig or nslookup output, or check one domain at a time."). A bare DKIM value without a selector
gets `selector = None` and is evaluated for key strength only (title says "unnamed selector").

TXT strings at a name that do not carry the expected version tag are ignored for that type
(an apex TXT `google-site-verification=…` is not an SPF record), exactly as receivers do.

**Evidence of absence and check order (integration note).** An `nslookup` "No answer"
(`*** … can't find <name>: No answer`) is evidence only for the type that was queried: the
reader takes it from the command line (`-type=`, `-q=`, `-querytype=`; none means A) or an
interactive `set type=`. A type-less one (default A query, or no command line at the apex) never
makes a TXT or MX record `missing`. Names that carry their type (`_dmarc.<d>`,
`<sel>._domainkey.<d>`) count as `missing` only with a visible command line or `-type` saying
TXT. NXDOMAIN ("Non-existent domain") always counts. As built at integration, a "No answer" with
no command line at all still counts for those typed names (M6 re-review m1, in BACKLOG).
Create-time checks run `paste_too_large` before `paste_empty` and `paste_unattributed`: an
oversized paste is refused without being parsed.

### 5.2 SPF (`email/spf.py`, RFC 7208)

Grammar (case-insensitive): `record = "v=spf1" *( 1*SP ( directive / modifier ) ) *SP`;
`directive = [ "+" / "-" / "?" / "~" ] mechanism`; mechanisms `all`, `include:<domain-spec>`,
`a[:<domain-spec>][/<cidr4>][//<cidr6>]`, `mx[…same…]`, `ptr[:<domain-spec>]`,
`ip4:<ipv4>[/<0-32>]`, `ip6:<ipv6>[/<0-128>]`, `exists:<domain-spec>`; modifiers
`redirect=<domain-spec>`, `exp=<domain-spec>`, unknown `name=value` (ignored, RFC §6). IP
literals are checked with `ipaddress` (strict=False for host bits, but host bits set is a
`spf.syntax` LOW note "ip4:203.0.113.7/24 has host bits set").

`parse_spf(value) -> SpfRecord{terms: list[SpfTerm], errors: list[str], all_qualifier: str |
None, redirect: str | None, lookup_terms: int, length: int}`. A term that does not parse →
`errors` (permerror) and the term is kept as `kind="invalid"` so the card can show it.
Domain-specs containing `%{` are macros: not expanded, not queried, counted as one lookup,
and flagged INFO `spf.macros`.

**Evaluation** (`evaluate.spf_tree`) walks includes/redirect depth-first with a `Lookup`
callable (pasted table or live resolver):
- **Lookup count** (RFC §4.6.4): `include`, `a`, `mx`, `ptr`, `exists`, `redirect` count one
  each, across the whole tree; `all`, `ip4`, `ip6`, `exp` count zero. `a`/`mx`/`ptr`/`exists`
  targets are **not** resolved (count only). The walk stops expanding once the count reaches 11
  (the record already fails), and at **depth 10**.
- **Include target** without a `v=spf1` record → permerror (`spf.include_missing`); target
  not available (pasted: not pasted; live: refused name, cap reached, lookup failed) →
  `unverified` (`spf.include_unverified`, INFO), and the total lookup count is reported as
  "at least N".
- **Loop**: a target already on the current path (case-insensitive, trailing dot stripped)
  → `spf.include_loop`, not expanded again.
- **Void lookups** (live only): include/redirect targets answering NXDOMAIN or no data; more
  than 2 → `spf.void_lookups`.
- `redirect=` is ignored when an `all` mechanism exists (`spf.redirect_ignored`, LOW); a
  redirect's `all` becomes the effective `all`. Terms after `all` are ignored
  (`spf.after_all`, INFO).
- Effective result for unmatched mail: the `all` qualifier, else the redirect target's, else
  neutral (`spf.no_all`).

**Test vectors** (`tests/unit/email/test_spf.py`; record → rule ids, lookup count):

| # | Input | Expected |
|---|---|---|
| S1 | `v=spf1 +all` | `spf.all_pass` (critical); 0 |
| S2 | `v=spf1 include:_spf.google.com ~all` + pasted `_spf.google.com` with 3 includes | `spf.all_softfail`; 4 |
| S3 | `v=spf1 include:_spf.google.com -all`, include not pasted | `spf.include_unverified`; "at least 1" |
| S4 | `v=spf1 a mx ptr -all` | `spf.ptr`; 3 |
| S5 | 11 `include:` terms, each target `v=spf1 -all` | `spf.too_many_lookups`; 11 |
| S6 | 9 lookups | `spf.lookups_near_limit` |
| S7 | `v=spf1 ip4:10.0.0.0/8 -all` | `spf.wide_network` |
| S8 | `v=spf1 ip6:2001:db8::/16 -all` | `spf.wide_network` |
| S9 | two `v=spf1` TXT at the apex | `spf.multiple` |
| S10 | `v=spf1 include:a.test -all`; `a.test` → `v=spf1 include:example.com -all` | `spf.include_loop` |
| S11 | `v=spf1 ip4:203.0.113.5 foo:bar -all` | `spf.syntax` |
| S12 | `v=spf1 mx` | `spf.no_all` |
| S13 | `v=spf1 -all redirect=_spf.example.net` | `spf.redirect_ignored` |
| S14 | `V=SPF1 IP4:192.0.2.1 -ALL` | no finding (case-insensitive) |
| S15 | `v=spf10 -all` | not an SPF record → with "There is no such record" off: `not_provided` |
| S16 | record of 600 bytes | `spf.too_long` |
| S17 | `v=spf1 exists:%{i}._spf.example.com -all` | `spf.macros`; 1 |

### 5.3 DMARC (`email/dmarc.py`, RFC 7489 + DMARCbis tags)

Record at `_dmarc.<domain>`: `tag-list = tag *( ";" tag ) [";"]`, `tag = name "=" value`,
whitespace around `;` and `=` ignored. `v` must be the first tag and equal `DMARC1`
(case-insensitive match accepted; the card notes "some receivers require exactly DMARC1").
Known tags: `v`, `p` (`none|quarantine|reject`, required), `sp` (same values), `np`
(DMARCbis), `pct` (integer 0..100), `rua`/`ruf` (comma-separated `mailto:` URIs, optional
`!<size>[kmgt]`), `adkim`/`aspf` (`r|s`), `fo` (`0|1|d|s`, colon-separated), `rf`, `ri`
(integer), `t` (DMARCbis `y|n`). Unknown tags are listed on the card and ignored.

`parse_dmarc(value) -> DmarcRecord{tags: dict, errors: list[str]}`; `errors` (any → 
`dmarc.malformed`): `v` missing or not first, duplicate tag, `p` missing, `p`/`sp`/`np`
value unknown, `pct` not an integer in range, a `rua`/`ruf` entry that is not `mailto:`.
Multiple TXT records starting `v=DMARC1` at one name → `dmarc.multiple` (receivers then apply
no DMARC at all).

**Organisational domain fallback** (RFC 7489 §6.6.3): when `_dmarc.<sub.example.com>` is
`missing`, look up `_dmarc.<org>` where `org` is `names.registrable(domain)` (§7.4). Found →
the subdomain is covered by the parent's `sp=` (else `p=`); evaluate that policy, add
`dmarc.inherited` (INFO), and say on the card that the policy came from the parent. Pasted
mode: the parent's record counts when it is pasted (attributed via the owner name).

**External report destinations**: for each `rua` address whose domain is not the scan domain
nor its org domain, live mode queries `<scan-domain>._report._dmarc.<rua-domain>` (at most 2
per domain); no `v=DMARC1` answer → `dmarc.rua_unauthorised` (LOW). Pasted mode: not checked,
no finding.

| # | Input at `_dmarc.example.com` | Expected |
|---|---|---|
| D1 | (dig NXDOMAIN) | `dmarc.missing` |
| D2 | `v=DMARC1; p=none; rua=mailto:d@example.com` | `dmarc.p_none` |
| D3 | `v=DMARC1; p=reject` | `dmarc.no_rua` |
| D4 | `p=reject; v=DMARC1` | `dmarc.malformed` |
| D5 | `v=DMARC1; p=reject; p=none` | `dmarc.malformed` |
| D6 | `v=DMARC1; p=quarantine; pct=25; rua=mailto:d@example.com` | `dmarc.pct_partial`, `dmarc.p_quarantine` |
| D7 | `v=DMARC1; p=reject; sp=none; rua=mailto:d@example.com` | `dmarc.sp_none` |
| D8 | `v=DMARC1; p=reject; adkim=x; rua=mailto:d@example.com` | `dmarc.alignment_invalid` |
| D9 | two `v=DMARC1` records | `dmarc.multiple` |
| D10 | `v=DMARC1; p=reject; rua=mailto:x@vendor.example` (live, no auth record) | `dmarc.rua_unauthorised` |
| D11 | `v=DMARC1; p=reject; rua=https://x` | `dmarc.malformed` |
| D12 | sub-domain missing, parent `p=reject` | `dmarc.inherited` only |

### 5.4 DKIM (`email/dkim.py`, RFC 6376 §3.6.1, RFC 8301, RFC 8463)

Record at `<selector>._domainkey.<domain>`: tag-list as DMARC. Tags: `v` (optional; if present
must be first and `DKIM1`), `h` (colon-separated hash list), `k` (`rsa` default, `ed25519`),
`n`, `p` (base64, required; empty = revoked), `s` (`*` or `email`), `t` (colon-separated
flags: `y` testing, `s` strict). Folding whitespace inside `p=` is removed before decoding;
`base64.b64decode(…, validate=True)` after stripping whitespace; failure → `dkim.malformed`.

**Key size, stdlib only** (`dkim.rsa_bits(der) -> int | None`): a minimal DER reader
(tag, length with long-form ≤ 4 bytes, bounds-checked against the buffer, depth ≤ 4) accepts
(a) `SubjectPublicKeyInfo` = `SEQUENCE { SEQUENCE { OID 1.2.840.113549.1.1.1, NULL? },
BIT STRING (0 unused bits) { SEQUENCE { INTEGER n, INTEGER e } } }` and (b) a bare PKCS#1
`RSAPublicKey` = `SEQUENCE { INTEGER n, INTEGER e }`. Bits = `int.from_bytes(n).bit_length()`
(leading `0x00` stripped). Anything else → `None` → `dkim.malformed`. `k=ed25519`: `p`
decodes to exactly 32 bytes, else malformed; no size finding. DER input is capped at 4 KiB.

Selectors tried: §6.4. `h=sha1` only (no `sha256`) → `dkim.sha1_only`.

| # | Input | Expected |
|---|---|---|
| K1 | 512-bit RSA SPKI | `dkim.key_weak` (critical), params `bits=512` |
| K2 | 1024-bit RSA SPKI | `dkim.key_1024` |
| K3 | 2048-bit RSA SPKI | none |
| K4 | 2048-bit PKCS#1 bare | none |
| K5 | `v=DKIM1; k=ed25519; p=<32 bytes>` | none |
| K6 | `v=DKIM1; p=` (only selector found) | `dkim.revoked` (high) |
| K7 | `p=` on `s1`, 2048-bit on `s2` | `dkim.revoked_rotated` (info) |
| K8 | `v=DKIM1; t=y; p=<2048>` | `dkim.testing` |
| K9 | `v=DKIM1; p=!!!` | `dkim.malformed` |
| K10 | `v=DKIM1; h=sha1; p=<2048>` | `dkim.sha1_only` |
| K11 | DER with length field pointing past the end | `dkim.malformed`, no exception |
| K12 | no selector found (live, all NXDOMAIN) | `dkim.none_found` (low confidence) |

Key vectors live in `tests/fixtures/email/keys.json` (base64 SPKI/PKCS#1 of 512/1024/2048/4096
RSA and one ed25519 key), generated once with `openssl` and committed with the command used;
tests never generate keys.

### 5.5 MX (`email/mx.py`)

Values `"<pref> <host>"`, `pref` 0..65535, host a valid name. Null MX (RFC 7505) is a single
`0 .` → `mx.null` (INFO: "this domain says it receives no mail"); a null MX together with an
SPF that is not exactly `v=spf1 -all` adds `mx.null_spf_open` (LOW). Live `missing` →
`mx.missing` (INFO). Pasted: presence only. MX hosts are never resolved.

### 5.6 MTA-STS, TLS-RPT, BIMI (`email/mtasts.py`, `tlsrpt.py`, `bimi.py`)

- `_mta-sts.<d>` TXT: `v=STSv1` first, `id=` 1..32 alphanumerics, required. Errors →
  `mta_sts.malformed` (LOW). Missing while the domain has MX → `mta_sts.missing` (INFO).
- Policy file (pasted only; never fetched): lines `key: value`; `version: STSv1`, `mode`
  ∈ `enforce|testing|none`, ≥ 1 `mx:` (wildcard `*.` allowed in the first label), `max_age`
  integer 0..31557600. Errors → `mta_sts.policy_malformed` (LOW); `mode: testing` →
  `mta_sts.testing` (INFO); `mode: none` → `mta_sts.disabled` (LOW).
- `_smtp._tls.<d>` TXT: `v=TLSRPTv1` first, `rua=` comma-separated `mailto:`/`https:` URIs,
  required. Errors → `tls_rpt.malformed` (LOW); missing while MTA-STS exists →
  `tls_rpt.missing` (INFO).
- `default._bimi.<d>` TXT: `v=BIMI1` first, `l=` (https URL or empty), `a=` (https URL or
  empty). Shown as text, never fetched. Present while DMARC is not `quarantine`/`reject` at
  `pct=100` → `bimi.without_enforcement` (LOW); errors → `bimi.malformed` (INFO).

| # | Input | Expected |
|---|---|---|
| M1 | MX `0 .`, SPF `v=spf1 -all` | `mx.null` |
| M2 | MX `0 .`, SPF `v=spf1 include:x -all` | `mx.null`, `mx.null_spf_open` |
| M3 | `_mta-sts` `v=STSv1;` (no id) | `mta_sts.malformed` |
| M4 | policy `version: STSv1\nmode: testing\nmx: mx.example.com\nmax_age: 86400` | `mta_sts.testing` |
| M5 | `_smtp._tls` `v=TLSRPTv1; rua=ftp://x` | `tls_rpt.malformed` |
| M6 | BIMI present, DMARC `p=none` | `bimi.without_enforcement` |

### 5.7 Email header block (`email/headers.py`)

A pasted header block is evidence about **one message**, not configuration, so it yields few
findings and mostly feeds the other checks:

- `DKIM-Signature:` tags `d=`, `s=`, `a=` → each `(d, s)` pair whose `d` is (or is under) a
  scan domain adds `s` to that domain's selector list (live mode then looks it up; pasted mode
  shows "Selector `s` signed this message — paste `s._domainkey.<d>` to check its key").
  `a=rsa-sha1` → `header.dkim_sha1` (MEDIUM).
- `Authentication-Results:` / `ARC-Authentication-Results:` method results
  `spf=`, `dkim=`, `dmarc=` with `header.d`, `header.from`, `smtp.mailfrom` properties →
  shown on a "This message" card; any `fail`/`softfail`/`permerror`/`temperror` for a scan
  domain → `header.auth_failed` (LOW, params `method`, `result`).
- `From:` domain vs DKIM `d=` and `Return-Path` domain: neither aligned (relaxed: same
  registrable domain) → `header.not_aligned` (LOW): "DMARC would fail for this message".
- Only the first 5 `DKIM-Signature` and 10 `Authentication-Results` headers are read; header
  values are capped at 2048 chars after unfolding.

| # | Input | Expected |
|---|---|---|
| H1 | `DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=google; …` | selector `google` added; no finding |
| H2 | `Authentication-Results: mx.google.com; dmarc=fail (p=NONE) header.from=example.com` | `header.auth_failed` |
| H3 | `From: a@example.com`, DKIM `d=sendgrid.net`, `Return-Path: <b@bounces.sendgrid.net>` | `header.not_aligned` |
| H4 | DKIM `a=rsa-sha1` | `header.dkim_sha1` |

### 5.8 Names (`email/names.py`)

`normalise_domain(text) -> str` raises `NameRefused(code, message)`:
1. strip whitespace, a leading `@`, a trailing dot; reject `/`, `:`, spaces, `@` inside;
   lower-case; IDNA-encode with Python's `"idna"` codec (U-labels → `xn--`; errors →
   `invalid_name`);
2. total ≤ 253 chars, ≥ 2 labels, each label 1..63 of `[a-z0-9-]` not starting or ending with
   `-`; the TLD is not all digits; IPv4/IPv6 literals → `ip_literal`;
3. **live mode and harvesting only** — refused with `reserved_name`: the TLDs and suffixes
   `local localhost test invalid example internal lan home corp intranet private onion alt
   home.arpa` (RFC 2606, 6761, 6762, 8375, 9476 and common private zones) and the second-level
   names `example.com example.net example.org`. Pasted mode accepts them (nothing is sent, and
   demos use `example.com`).

`owner_name(domain, prefix)` builds query names from fixed prefixes only (`_dmarc`,
`<selector>._domainkey`, `_mta-sts`, `_smtp._tls`, `default._bimi`,
`<d>._report._dmarc`); selectors must match `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`
and ≤ 63 chars each; anything else is refused before it reaches the resolver. SPF/DMARC
targets taken from records go through steps 1–3 too (a target `internal.corp` is never queried:
`refused`, shown as unverified).

`registrable(domain) -> str`: last two labels, or last three when the last two are in
`MULTI_LABEL_SUFFIXES` (a short built-in tuple: `co.uk org.uk ac.uk gov.uk me.uk ltd.uk
plc.uk com.au net.au org.au edu.au gov.au co.nz org.nz co.jp ne.jp or.jp com.br net.br com.cn
com.hk com.sg com.my co.in net.in org.in co.za com.mx com.ar com.tr com.sa com.eg com.pk
co.il co.kr com.tw com.ua com.vn com.ph co.id` and `gov.<cc>`/`edu.<cc>`/`ac.<cc>` for
any two-letter `<cc>`). Documented as a heuristic in the code and on the card ("parent domain
guessed as example.co.uk").

### 5.9 Error handling

- Parsers never raise on input; a bug-class exception inside one record's evaluation is caught
  per record, logged with `log.exception`, turned into a warn event "Could not evaluate the
  DMARC record of example.com (internal error)", and that record becomes `unverified` (so
  coverage is `partial`, never a silent pass).
- Create-time validation errors (§10.2) use the envelope with plain hints. A paste with
  **zero** recognised records and no header block fails `422 paste_empty` ("Nothing in the
  pasted text looks like a DNS record. Paste the output of nslookup -type=txt, dig TXT or
  your DNS host's record list.").
- Every string that reaches a finding, an event or `summary.email` passes `clean_text()`:
  C0/C1 controls (except `\t`) and bidi overrides (`textcheck.has_forbidden_controls` set)
  replaced with `�`, then capped (raw record 2048 chars in `summary.email`, 400 in
  `Finding.snippet`, 120 per template parameter).

## 6. Live resolver (`email/live.py`)

### 6.1 Decision: `dnspython`, wire format only, as a normal dependency

Options weighed:

| | Stdlib DNS-over-UDP (hand-written) | `dnspython` (chosen) |
|---|---|---|
| Message build/parse | ~150 lines: header, QNAME, compression pointers, TXT/MX/CNAME rdata, EDNS0; loop/bounds bugs are ours, on hostile input | `dns.message`, decades of fuzzing and use |
| TCP fallback on TC | ~40 lines (2-byte length framing) | `dns.asyncquery.tcp` |
| Finding the system resolver | POSIX `/etc/resolv.conf` (stale on macOS with VPNs); Windows: registry `Tcpip\Parameters\Interfaces\*\{NameServer,DhcpNameServer}` or `GetNetworkParams` via ctypes — untestable in CI with fidelity | `dns.resolver.Resolver(configure=True).nameservers` (registry on Windows, `/etc/resolv.conf` on macOS and Linux); read-only, no packets |
| Packaging | none | one pure-Python wheel (`py3-none-any`, ISC licence, no required dependencies, ~300 KB) |
| Async + cancel | build our own `DatagramProtocol` | `dns.asyncquery` on asyncio |

Hand-writing is "zero dependencies" but not *smaller in risk*: the parser of untrusted
responses and the Windows resolver discovery are the two places a bug hurts and the two we
cannot test well. `dnspython` is a pure-Python wheel, so it cannot fail to install the way
Semgrep can (no `ARM64` marker, no native code); an optional extra would add a capability
branch, setup/CI flags and a "live DNS unavailable" state for no gain. Therefore:
`dnspython>=2.7,<3` becomes a **normal** runtime dependency, added to `pyproject.toml` and
`uv.lock` by the FOUNDATION (§13 F16, one lockfile edit for all lanes). Setup already runs
`uv sync --frozen`; run scripts still never sync.

Usage is restricted (enforced by a unit test that greps `app/email` for forbidden calls):
`dns.message.make_query`, `dns.name.from_text(…, origin=dns.name.root)`,
`dns.asyncquery.udp`, `dns.asyncquery.tcp`, `dns.rdatatype`, `dns.rcode`, `dns.flags`,
`dns.exception`, and `dns.resolver.Resolver(configure=True)` **only** in
`discover_resolvers()` to read `.nameservers`. Never `dns.resolver.resolve`/`query`/
`resolve_address`, never `dns.query.https`/`tls`/`quic`, never zone transfers.

### 6.2 Opt-in, resolvers and the egress policy

1. **Create time** (`POST /api/scans`, kind `email`, `mode: "live"`): `read_settings()`
   `allow_dns_live` false → `403 dns_live_disabled`, message "Live DNS lookups are turned off",
   hint "Turn on Allow live DNS lookups in Settings, or paste the records instead".
2. **Job start**: settings are read again (contract R3 pattern); off → the scan fails with the
   same message and no packet is sent.
3. **Every query**: `netpolicy` re-checks the opt-in through its callable (settings read with
   a ≤ 1 s cache). Turned off mid-run → the remaining queries are denied
   (`EgressDenied("opt_in_off")`), one warn event "Live DNS lookups were turned off in
   Settings; stopped after N lookups", affected records `lookup_failed`, coverage `partial`.

**Resolvers**: `discover_resolvers() -> list[str]` returns at most 3 nameserver IPs from
`Resolver(configure=True).nameservers`, de-duplicated, in order. IPv4 and IPv6 are both
accepted, including link-local with a zone (`fe80::1%en0`) and loopback stub resolvers
(`127.0.0.53` systemd-resolved, `127.0.0.1` dnsmasq): this is the user's own resolver, not a
chosen destination. Discovery raising or returning nothing → the scan fails
`no_resolver` ("VibeScan could not find this PC's DNS resolver", hint "Check your network
connection, or paste the records instead"). When `Settings.dns_resolver_for_tests`
(`VIBESCAN_DNS_RESOLVER_FOR_TESTS`, validator: only `127.0.0.1:<port>`, §13 F11) is set it is
the **only** resolver, port included, and discovery is never called; production never sets it.

**Egress policy** (`app/netpolicy.py`, FOUNDATION, §13 F10): the job opens one
`OutboundBudget(purpose="dns", allowed=<the resolver set, port 53 (or the test port)>,
max_ops=MAX_QUERIES_PER_SCAN, max_wall_s=SCAN_WALL_S, concurrency=MAX_CONCURRENCY,
cancel=ctx.cancel, events=events, opt_in=lambda: allow_dns_live())`. Every UDP or TCP query
runs inside `async with budget.permit(Destination(ip, port, transport), label=…) as p:` and
ends with `p.outcome(result, detail)`. The permit refuses (`EgressDenied`) a destination not
in `allowed`, a spent op budget, an exceeded wall clock, a set cancel token or an opt-in that
is off. There is no other socket in `app/email`.

### 6.3 Queries, caps and timeouts

Constants in `email/live.py` (module-level so tests can lower them):

| Name | Value | Meaning |
|---|---|---|
| `QUERY_TIMEOUT_S` | 3.0 | one UDP attempt (product spec `timeout=3`) |
| `NAME_LIFETIME_S` | 8.0 | all attempts for one name/type, TCP included (product spec `lifetime=8`) |
| `ATTEMPTS` | 2 | UDP attempts per name/type; the second goes to the next resolver when there is one |
| `TCP_TIMEOUT_S` | 4.0 | TCP retry after a truncated (TC) UDP answer |
| `MAX_CONCURRENCY` | 8 | in-flight queries per scan (product spec) |
| `MAX_QUERIES_PER_DOMAIN` | 40 | every packet counts, retries included |
| `MAX_QUERIES_PER_SCAN` | 120 | ≤ 5 domains share it |
| `SCAN_WALL_S` | 60 | whole live phase (product spec §7) |
| `SPF_MAX_DEPTH` | 10 | include/redirect nesting |
| `SPF_MAX_LOOKUPS` | 10 | RFC limit; expansion stops at 11 |
| `MAX_SELECTORS` | 24 | DKIM selectors tried per domain |
| `MAX_RUA_AUTH` | 2 | external DMARC report authorisation lookups per domain |
| `EDNS_PAYLOAD` | 1232 | EDNS0 UDP size (DNS flag day 2020) |

Query plan per domain, in order (later steps are dropped first when a cap is reached; dropped
names are `lookup_failed` with note "not looked up: limit reached"):
1. `TXT <d>` (SPF), `TXT _dmarc.<d>`, `MX <d>`;
2. SPF include/redirect targets, breadth-first by depth, until the lookup count or depth cap;
3. DKIM: selectors from the request, then from a pasted header block, then provider hints
   from harvesting (§7.3), then the common list (`email/selectors.py`, product spec §12:
   `selector1 selector2 google s1 s2 smtpapi k1 k2 k3 mandrill zoho mg mailgun pic krs smtp
   default dkim mail resend`), stopping after the first 2 selectors with usable keys or at
   `MAX_SELECTORS`;
4. `TXT _dmarc.<org>` when step 1's DMARC was missing and `<org> != <d>`;
5. `TXT _mta-sts.<d>`, `TXT _smtp._tls.<d>`, `TXT default._bimi.<d>`;
6. DMARC external report authorisation (`MAX_RUA_AUTH`).

**Wildcard check first** (product spec §12): before DKIM guessing, one `TXT
<random-16-hex>._domainkey.<d>` query; a TXT answer means the zone has a wildcard, so guessed
selectors are not trusted: DKIM guessing is skipped, user/header selectors still run, and an
INFO note says "This domain answers every name; selectors were not guessed".

Every query: `dns.message.make_query(qname, rdtype, use_edns=0, payload=EDNS_PAYLOAD,
want_dnssec=False)` with RD set; absolute names (`origin=dns.name.root`), so no search list
applies. Answer handling:

| Response | Result |
|---|---|
| NOERROR with RRs of the type (CNAME chains followed by the resolver; the final owner is recorded) | `found` |
| NXDOMAIN, or NOERROR with no RRs of the type | `missing` (void lookup for SPF targets) |
| TC flag | retry once over TCP to the same resolver |
| SERVFAIL, REFUSED, FORMERR, NOTIMP, other | `lookup_failed`, warn event |
| timeout after `ATTEMPTS`, `ConnectionResetError`/`OSError` (Windows ICMP unreachable) | next resolver, then `lookup_failed` |
| reply with the wrong id/question, or from another address | ignored (`ignore_unexpected=True`), the attempt keeps waiting until its timeout |
| answer > 65535 bytes, > 50 RRs, or a TXT RR > 4096 bytes | first 50 RRs / 4096 bytes kept, note "answer cut" |

### 6.4 Logging

Each query ends with exactly one `scan_events` row written through the permit
(`phase="dns"`, level `info`, `warn` for failures), message format (≤ 200 chars):
`TXT _dmarc.example.com → 1 record · 23 ms` / `→ no such name` / `→ no TXT record` /
`→ SERVFAIL` / `→ timed out` / `→ over TCP, 2 records`; refused names and cap stops are logged
as `warn` without a packet ("Not looked up: internal.corp is a private name"). The job adds one
summary line at the end of the phase: `"Looked up 23 DNS names via 192.168.1.1 in 1.9 s"`.
`ScanEvents.diagnostic("dns", {...})` stores `{resolvers, queries: [{qname, qtype, transport,
resolver, rcode, answers, ms, outcome}], capped: bool, denied: int, wall_s}` (≤ 120 query
entries). `GET /api/scans/{id}` shows the last 50 plain events (R39); `/diagnostics` shows
all.

### 6.5 IPv6, private names, special names

- Resolver addresses may be IPv6; dnspython opens an `AF_INET6` socket for them. A failure to
  open one (IPv6 disabled) is `OSError` → next resolver.
- We never query AAAA/A records (nothing to connect to). `ip6:` SPF terms are parsed only.
- Names refused by §5.8 step 3 never leave the process (state `refused`, INFO note).
- `.local` is mDNS; `.onion` is Tor; `home.arpa`/`.lan`/`.internal` are private by design:
  refusing them avoids leaking internal names to an upstream resolver.

### 6.6 Windows notes

- UDP to a closed port returns ICMP unreachable, which Windows surfaces as
  `ConnectionResetError` (WSAECONNRESET 10054) on the next receive: handled as "no answer from
  this resolver" (§6.3). A test sends to a closed `127.0.0.1` port on every OS.
- Discovery reads the registry through dnspython (no WMI, no subprocess). Machines with
  several adapters list several nameservers; the first 3 are used.
- No raw sockets, no admin rights, no firewall prompt (outbound UDP from python.exe to the
  resolver is allowed by default; inbound is never opened).

## 7. Domain harvesting (`email/harvest.py`)

### 7.1 Where it runs (the seam with M3)

M3 owns `intake/inventory.py` and `jobs/pipeline.py`, so harvesting is **not** a change to
either. It is a **post-inventory step** registered through a FOUNDATION registry (§13 F9):

```python
# app/jobs/hooks.py (FOUNDATION)
@dataclass(frozen=True)
class InventoryStepContext:
    scan_id: str
    src: Path                         # Workspace.src (read-only tree)
    files: Sequence[FileInfo]         # build_inventory() output, skipped rows included
    check: Callable[[], None]         # raises ScanCancelled when the scan's token is set
    events: ScanEvents                # the scan's own (touch_scan=True) instance
    deadline_s: float                 # per-step wall budget, 3.0

InventoryStep = Callable[[InventoryStepContext], Mapping[str, object]]
def register_inventory_step(name: str, fn: InventoryStep, *, keys: tuple[str, ...]) -> None
def run_inventory_steps(ctx: InventoryStepContext) -> dict[str, object]
```

The pipeline calls `run_inventory_steps` once, in the scan thread, right after
`_phase_inventory` (inside the inventory band, no progress writes of its own), and merges the
returned keys into the summary dict before the summary commit. Each step's returned mapping
may only contain its declared `keys` (others dropped with a warning). A step that raises
anything but `ScanCancelled`, or overruns `deadline_s` (checked by the step through `check`
and its own clock), is isolated: warn event "<name> failed: …", diagnostic
`inventory_steps.<name> = {status, duration_s, error}`, its keys absent; the scan continues.
`ScanCancelled` propagates (normal cancel). M3 keeps this one call when it edits
`pipeline.py`; M6 registers `register_inventory_step("email_domains", harvest_step,
keys=("email_domains",))` from `app/email/plugin.py::register()`.

Why not an after-summary hook: hooks run after `done`, so the results page could render before
the domains exist, and a late `summary_json` write races `PATCH /api/findings` re-counts.
Why not inside the inventory: M3 is rewriting that file in parallel.

### 7.2 What is read

Harvesting is byte-level text matching like the inventory's framework hints (no parsing as
code, no import, no execution), in-process, linear-time patterns only (`[ \t]` instead of `\s`
under `re.M`, no nested quantifiers, every quantifier bounded).

Files considered (from `ctx.files`, `skipped_reason is None`), at most 2000 files and 4 MiB of
text in total, first 256 KiB of each:
- dotenv: `.env`, `.env.*`, `*.env`, `*.env.example`, `*.env.sample` (inventory language
  `dotenv`);
- config: `*.py` named `settings*.py`, `config*.py`, `conf*.py`; `*.toml`, `*.ini`, `*.cfg`,
  `*.yaml`, `*.yml`, `*.json` (not lockfiles); `config/**/*.{js,ts}`;
- source: `*.py`, `*.js`, `*.mjs`, `*.cjs`, `*.ts`, `*.tsx`, `*.jsx`, `*.php`, `*.rb`, `*.go`,
  `*.java`, `*.kt`, `*.dart` — only lines that also match a mail context (below).

Excluded paths (case-insensitive, any segment): `node_modules/ vendor/ .git/ dist/ build/
.next/ coverage/ __pycache__/ site-packages/ tests/ test/ __tests__/ spec/ fixtures/ examples/
docs/`; files `package-lock.json yarn.lock pnpm-lock.yaml poetry.lock uv.lock Pipfile.lock
composer.lock Gemfile.lock go.sum LICENSE* AUTHORS* CONTRIBUTORS* CHANGELOG* *.md *.min.js`.
(`.env.example` is in scope on purpose: it is where vibe-coded apps write their real sender.)

### 7.3 Patterns

An **address** is `(?<![\w.+-])[A-Za-z0-9._%+-]{1,64}@(?P<dom>[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8})(?![\w-])`.
A **domain value** is the same `dom` group alone.

| Kind | Pattern (line-level, case-insensitive key match) | Confidence |
|---|---|---|
| key = address | key `(?:MAIL|EMAIL|SMTP|SENDGRID|MAILGUN|POSTMARK|RESEND|SES|SPARKPOST|BREVO|MAILJET)_?(?:DEFAULT_)?(?:FROM|SENDER|FROM_ADDRESS|FROM_EMAIL|REPLY_TO|USER|USERNAME)` or `DEFAULT_FROM_EMAIL` / `SERVER_EMAIL` / `NOREPLY_EMAIL` / `SUPPORT_EMAIL` / `CONTACT_EMAIL`, then `\s*[:=]\s*` and an address within 200 chars | high |
| key = domain | `(?:MAILGUN|MAIL|EMAIL|SENDING)_DOMAIN\s*[:=]\s*["']?<domain value>` | high |
| sender call | an address inside the first 200 chars after `from\s*[:=]\s*["'\`]`, `["']From["']\s*\]\s*=`, `sender\s*[:=]`, `from_email\s*=`, `setFrom\(`, `->from\(`, `send_mail\(` | medium |
| header literal | `From:\s*[^\n]{0,80}<?address>?` inside a string literal | medium |
| package.json | `"author"` string or object `email` | low |

Mail context (required for source files): the line or the 3 lines above match
`(?:mail|smtp|sendgrid|mailgun|nodemailer|postmark|resend|ses|email)` case-insensitive.

**Provider hints** (for DKIM selector order only, never a candidate domain): `EMAIL_HOST`/
`SMTP_HOST`/`MAIL_HOST` values and imports — `smtp.sendgrid.net`/`@sendgrid/mail` →
`sendgrid` (`s1 s2 smtpapi`); `smtp.mailgun.org`/`mailgun` → `mailgun` (`smtp mg mailgun k1 pic`);
`smtp.gmail.com`/`googlemail` → `google` (`google`); `smtp.office365.com`/`outlook` → `microsoft`
(`selector1 selector2`); `email-smtp.*.amazonaws.com`/`@aws-sdk/client-ses`/`boto3 ses` → `ses`
(no guessable selectors: the card says so); `smtp.postmarkapp.com` → `postmark` (none
guessable); `smtp.resend.com`/`resend` → `resend` (`resend`); `smtp.zoho.*` → `zoho` (`zoho
zmail`); `mandrillapp` → `mandrill` (`mandrill`).

### 7.4 False-positive controls

A candidate `dom` is normalised by §5.8 (steps 1–3, so reserved names are dropped) and then
dropped when:
- its registrable domain is a **mailbox provider**: `gmail.com googlemail.com outlook.com
  hotmail.com live.com msn.com yahoo.com ymail.com icloud.com me.com mac.com aol.com
  proton.me protonmail.com pm.me gmx.com gmx.de gmx.net web.de mail.ru yandex.ru yandex.com
  qq.com 163.com 126.com zohomail.com fastmail.com hey.com tutanota.com` (the app cannot fix
  Google's DNS);
- it is a **sending-provider or platform domain**: `sendgrid.net sendgrid.com mailgun.org
  mailgun.net amazonses.com amazonaws.com sparkpostmail.com mandrillapp.com mailchimp.com
  mcsv.net postmarkapp.com mtasv.net resend.dev brevo.com sendinblue.com mailjet.com
  vercel.app herokuapp.com netlify.app github.io pages.dev web.app firebaseapp.com appspot.com
  onrender.com fly.dev railway.app supabase.co azurewebsites.net cloudfront.net` and any
  subdomain of them;
- it is a **placeholder**: `domain.com yourdomain.com your-domain.com mydomain.com
  company.com yourcompany.com email.com mail.com test.com foo.com bar.com acme.com
  website.com site.com` or contains `xxx`, `changeme`, `placeholder`; or the address/domain is
  inside a template marker (`${`, `{{`, `<%`, `%s`, `%(`, `<domain>`, `{domain}`).

Kept candidates are grouped by `domain` (as written: `mail.example.com` stays distinct from
`example.com`; the card shows "parent domain example.com" when they differ and both are
offered), ranked by best confidence, then evidence count, then name; at most 10 domains, 3
evidence rows each.

### 7.5 Output

`summary.email_domains` (absent = harvesting did not run, e.g. an older scan; `[]` = ran and
found nothing):

```json
[{"domain": "example.com", "registrable": "example.com", "confidence": "high",
  "evidence": [{"file": ".env.example", "line": 12, "kind": "key", "key": "MAIL_FROM"}],
  "count": 4, "providers": ["sendgrid"]}]
```

No addresses (local parts) are stored. Harvesting writes one info event: `"Found 2 possible
sending domains (nothing was looked up)"` or nothing when there are none. It never produces a
finding and never changes coverage. Test fixture: `tests/fixtures/projects/mail-vibe/`
(`.env.example`, nodemailer `from:`, Django `DEFAULT_FROM_EMAIL`, a `package-lock.json` full of
author emails, a `gmail.com` and a `${DOMAIN}` placeholder) with the expected list in
`tests/fixtures/projects/mail-vibe/EXPECTED.yaml`.

## 8. Findings mapping (`email/rules.py`)

### 8.1 Draft shape

Every `Issue` becomes one `FindingDraft` (`backend/app/findings/schema.py`):

| Field | Value |
|---|---|
| `category` | `"email_auth"` |
| `title` | the rule's title template, rendered (§8.2) |
| `severity` / `severity_static` | the rule's severity (no AI, never changed afterwards) |
| `confidence` | the rule's confidence, lowered one step when the record's source is `declared_absent`, `header` or `powershell` (min `low`) |
| `cwe` | per rule (CWE-290 spoofing, CWE-326 weak key, CWE-328 weak hash, CWE-319 cleartext transport) |
| `owasp` | `"A05:2021"` (the category's meta) |
| `file`, `line_start`, `line_end` | `None` |
| `snippet` | the record text (≤ 400 chars), or `(no record at <name>)` / `(not looked up: <reason>)` |
| `context` | `[]` |
| `evidence` | `{"subject": <name>, "domain", "record", "name", "source", "state", "selector"?, "params", "query"?: {rcode, ms, resolver}}` |
| `remediation` | the rule's remediation template, rendered |
| `source_tool` | `"email"` |
| `rule_id` | `"vibescan.email." + rule` |

Persisted through `persist_subject_drafts` (§13 F8): exact-dedupe and fingerprint on
`(source_tool, rule_id, evidence.subject)`, so `spf.missing` on two domains, or `dkim.key_1024`
on two selectors, are two rows. Several offending terms in one record (two wide `ip4:`) are
one finding whose `params.value` lists them.

**Triage carry-over between checks**: after persisting, the job finds the latest previous
`done` email scan whose `target.domains` contains the domain, matches rows by fingerprint, and
copies `status`/`status_changed_at` when the old status is in `CARRY_STATUSES`
(`false_positive`, `accepted_risk`, `dismissed`, `backend/app/findings/statuses.py:12`), the
same rule M2 and M4 follow (R46). It never touches code-scan rows.

### 8.2 Templates

Templates use `str.format_map` over a dict that returns `"?"` for a missing key; values are
`clean_text()`-ed and capped at 120 chars (§5.9). Placeholders: `{domain}`, `{name}`,
`{value}`, `{selector}`, `{bits}`, `{count}`, `{target}`, `{method}`, `{result}`,
`{policy}`. Remediation text follows `core/remediation.dart` `splitRemediation`: the first
paragraph is **Why**, the rest is **Fix**, and an optional last line `See: <https URL>` is the
link (all links are `https://www.rfc-editor.org/…` or `https://datatracker.ietf.org/…`, shown
as a link the user may open; VibeScan never fetches them). A unit test checks every rule has a
title, a Why and a Fix paragraph, only known placeholders, and that any `See:` URL is on that allowlist.

### 8.3 Rule table

Confidence column: the default for record-derived evidence (pasted record, dig/nslookup, live).

| Rule (`vibescan.email.…`) | Sev | Conf | CWE | Title |
|---|---|---|---|---|
| `spf.missing` | high | high | 290 | `{domain} has no SPF record` |
| `spf.multiple` | high | high | 290 | `{domain} has more than one SPF record` |
| `spf.syntax` | high | high | 290 | `SPF record of {domain} has errors` |
| `spf.all_pass` | critical | high | 290 | `SPF lets any server send mail as {domain}` |
| `spf.all_neutral` | high | high | 290 | `SPF of {domain} ends in ?all (no protection)` |
| `spf.no_all` | high | high | 290 | `SPF of {domain} has no "all" rule` |
| `spf.all_softfail` | low | high | 290 | `SPF of {domain} ends in ~all (soft fail)` |
| `spf.ptr` | medium | high | 290 | `SPF of {domain} uses the deprecated ptr mechanism` |
| `spf.too_many_lookups` | high | high | 290 | `SPF of {domain} needs {count} DNS lookups (limit 10)` |
| `spf.lookups_near_limit` | low | high | 290 | `SPF of {domain} is close to the 10-lookup limit ({count})` |
| `spf.void_lookups` | medium | high | 290 | `SPF of {domain} points at {count} names that do not exist` |
| `spf.wide_network` | medium | high | 290 | `SPF of {domain} allows very large IP ranges` |
| `spf.too_long` | medium | high | 290 | `SPF record of {domain} is {count} bytes long` |
| `spf.include_loop` | high | high | 290 | `SPF of {domain} includes itself in a loop` |
| `spf.include_missing` | high | high | 290 | `SPF of {domain} includes {target}, which has no SPF record` |
| `spf.include_unverified` | info | low | 290 | `SPF include {target} was not checked` |
| `spf.macros` | info | medium | 290 | `SPF of {domain} uses macros VibeScan cannot expand` |
| `spf.redirect_ignored` | low | high | 290 | `SPF redirect of {domain} is ignored` |
| `spf.after_all` | info | high | 290 | `SPF of {domain} has terms after "all" that never apply` |
| `dmarc.missing` | high | high | 290 | `{domain} has no DMARC record` |
| `dmarc.malformed` | high | high | 290 | `DMARC record of {domain} is invalid` |
| `dmarc.multiple` | high | high | 290 | `{domain} has more than one DMARC record` |
| `dmarc.p_none` | medium | high | 290 | `DMARC of {domain} only monitors (p=none)` |
| `dmarc.p_quarantine` | info | high | 290 | `DMARC of {domain} quarantines instead of rejecting` |
| `dmarc.sp_none` | medium | high | 290 | `DMARC of {domain} does not protect subdomains (sp=none)` |
| `dmarc.pct_partial` | medium | high | 290 | `DMARC of {domain} applies to only {count}% of failing mail` |
| `dmarc.no_rua` | low | high | 290 | `DMARC of {domain} sends no reports (no rua)` |
| `dmarc.alignment_invalid` | low | high | 290 | `DMARC of {domain} has an invalid alignment setting` |
| `dmarc.rua_unauthorised` | low | high | 290 | `DMARC reports for {domain} may be refused by {target}` |
| `dmarc.inherited` | info | high | 290 | `{domain} uses the DMARC policy of {target}` |
| `dkim.none_found` | medium | low | 290 | `No DKIM key found for {domain}` |
| `dkim.revoked` | high | high | 290 | `DKIM selector {selector} of {domain} is revoked` |
| `dkim.revoked_rotated` | info | high | 290 | `Old DKIM selector {selector} of {domain} is revoked` |
| `dkim.key_weak` | critical | high | 326 | `DKIM key {selector} of {domain} is only {bits} bits` |
| `dkim.key_1024` | medium | high | 326 | `DKIM key {selector} of {domain} is 1024 bits` |
| `dkim.testing` | medium | high | 290 | `DKIM key {selector} of {domain} is in testing mode` |
| `dkim.malformed` | medium | high | 290 | `DKIM record {selector} of {domain} cannot be read` |
| `dkim.sha1_only` | medium | high | 328 | `DKIM key {selector} of {domain} allows only SHA-1` |
| `mx.null` | info | high | 290 | `{domain} says it receives no mail (null MX)` |
| `mx.null_spf_open` | low | high | 290 | `{domain} receives no mail but its SPF still allows senders` |
| `mx.missing` | info | high | 290 | `{domain} has no MX record` |
| `mta_sts.missing` | info | high | 319 | `{domain} has no MTA-STS record` |
| `mta_sts.malformed` | low | high | 319 | `MTA-STS record of {domain} is invalid` |
| `mta_sts.policy_malformed` | low | high | 319 | `MTA-STS policy of {domain} is invalid` |
| `mta_sts.testing` | info | high | 319 | `MTA-STS of {domain} is in testing mode` |
| `mta_sts.disabled` | low | high | 319 | `MTA-STS of {domain} is switched off (mode: none)` |
| `tls_rpt.missing` | info | high | 319 | `{domain} has no TLS-RPT record` |
| `tls_rpt.malformed` | low | high | 319 | `TLS-RPT record of {domain} is invalid` |
| `bimi.without_enforcement` | low | high | 290 | `BIMI of {domain} will be ignored without DMARC enforcement` |
| `bimi.malformed` | info | high | 290 | `BIMI record of {domain} is invalid` |
| `header.dkim_sha1` | medium | medium | 328 | `The pasted message was signed with SHA-1` |
| `header.auth_failed` | low | medium | 290 | `The pasted message failed {method} ({result})` |
| `header.not_aligned` | low | medium | 290 | `The pasted message would fail DMARC alignment` |

### 8.4 Remediation text (exact)

Each block is `== <rule> ==` followed by the template verbatim (Why paragraph, blank line, Fix,
optional `See:` line). `rules.py` holds them as triple-quoted strings; a golden test compares
them with this section.

```text
== spf.missing ==
Without an SPF record, receiving mail servers cannot tell which servers are allowed to send mail as {domain}, so mail forged in your name is not stopped by SPF.

Publish one TXT record at {domain} that lists every service that sends your mail and ends in -all, for example: v=spf1 include:_spf.google.com -all (use the include your mail provider documents). Then run this check again.
See: https://www.rfc-editor.org/rfc/rfc7208#section-3

== spf.multiple ==
{domain} publishes {count} TXT records starting with v=spf1. Receivers treat that as a permanent error, so SPF protects nothing.

Merge them into a single record: keep one v=spf1, combine all include:, ip4: and ip6: terms, and end with one -all. Delete the other SPF records at your DNS host.
See: https://www.rfc-editor.org/rfc/rfc7208#section-4.5

== spf.syntax ==
The SPF record of {domain} contains terms receivers cannot parse ({value}). A syntax error makes the whole record fail, so SPF protects nothing.

Fix or remove the listed terms. Valid terms are include:, a, mx, ip4:, ip6:, exists:, redirect= and a final -all or ~all, separated by single spaces.
See: https://www.rfc-editor.org/rfc/rfc7208#section-12

== spf.all_pass ==
The SPF record of {domain} ends in +all, which tells every mail server on the internet that it may send mail as {domain}. Anyone can forge your address and pass SPF.

Replace +all with -all (or ~all while you confirm that every service sending for you is listed), for example: v=spf1 include:_spf.google.com -all. Publish the change, then run this check again.
See: https://www.rfc-editor.org/rfc/rfc7208#section-5.1

== spf.all_neutral ==
The SPF record of {domain} ends in ?all, which tells receivers to treat mail from any other server as neutral: forged mail is neither rejected nor marked.

Replace ?all with -all (or ~all while you test), after checking that every service sending for you is listed.
See: https://www.rfc-editor.org/rfc/rfc7208#section-8.2

== spf.no_all ==
The SPF record of {domain} has no all term and no redirect=, so mail from servers not listed gets a neutral result, the same as ?all. Forged mail is not stopped.

Add -all at the end of the record (or ~all while you test), for example: {value} -all.
See: https://www.rfc-editor.org/rfc/rfc7208#section-4.7

== spf.all_softfail ==
The SPF record of {domain} ends in ~all (soft fail): mail from other servers is marked suspicious but is usually still delivered. Combined with a DMARC policy of quarantine or reject this is acceptable; on its own it is weak.

When you are sure every sending service is listed, change ~all to -all, and make sure DMARC is set to p=quarantine or p=reject.
See: https://www.rfc-editor.org/rfc/rfc7208#section-8.5

== spf.ptr ==
The SPF record of {domain} uses ptr, which RFC 7208 says should not be used: it is slow, unreliable and some receivers ignore or penalise it.

Replace ptr with the ip4:/ip6: ranges or include: of the servers that really send your mail.
See: https://www.rfc-editor.org/rfc/rfc7208#section-5.5

== spf.too_many_lookups ==
Checking the SPF record of {domain} needs {count} DNS lookups (include, a, mx, ptr, exists and redirect across all nested includes). Receivers stop at 10 and return a permanent error, so SPF fails for all your mail.

Remove includes of services you no longer use, replace a and mx with ip4:/ip6: ranges where you can, or ask your provider for a flatter include. Aim for 8 lookups or fewer.
See: https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4

== spf.lookups_near_limit ==
Checking the SPF record of {domain} needs {count} DNS lookups; the limit is 10. One more include from a provider (or a provider changing theirs) breaks SPF for all your mail.

Remove includes you no longer use, or replace a and mx with ip4:/ip6: ranges, to leave some headroom.
See: https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4

== spf.void_lookups ==
The SPF record of {domain} points at {count} names that do not exist ({value}). Receivers allow at most two such void lookups before returning a permanent error.

Remove the include:, a or mx terms that point at names which no longer exist.
See: https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4

== spf.wide_network ==
The SPF record of {domain} authorises very large IP ranges ({value}). Anyone who can send mail from any address in those ranges (for example other customers of the same hosting provider) passes SPF as {domain}.

List only the addresses of your own mail servers, or use your provider's include: instead of a whole network range.
See: https://www.rfc-editor.org/rfc/rfc7208#section-5.6

== spf.too_long ==
The SPF record of {domain} is {count} bytes long. Records over 512 bytes can make DNS answers too large for some resolvers, and some receivers then treat SPF as failed.

Shorten the record: remove unused includes and merge ip4:/ip6: ranges, or move groups of terms into a separate include you control.
See: https://www.rfc-editor.org/rfc/rfc7208#section-3.4

== spf.include_loop ==
The SPF record of {domain} includes {target}, which leads back to a record already being checked. Receivers stop with a permanent error, so SPF fails for your mail.

Remove the include that points back to {target}.
See: https://www.rfc-editor.org/rfc/rfc7208#section-5.2

== spf.include_missing ==
The SPF record of {domain} includes {target}, but {target} has no SPF record. Receivers treat this as a permanent error, so SPF fails for all your mail.

Remove include:{target}, or replace it with the include your mail provider currently documents.
See: https://www.rfc-editor.org/rfc/rfc7208#section-5.2

== spf.include_unverified ==
The SPF record of {domain} includes {target}, which VibeScan did not check ({value}). The lookup count and the final result are therefore incomplete; this is not a pass.

Paste the TXT record of {target} too (nslookup -type=txt {target}), or run a live lookup if you have turned it on in Settings.

== spf.macros ==
The SPF record of {domain} uses macros ({value}). Their result depends on each message, so VibeScan cannot evaluate them; the terms were counted as one lookup each.

If you did not add these on purpose, replace them with plain include: or ip4:/ip6: terms.
See: https://www.rfc-editor.org/rfc/rfc7208#section-7

== spf.redirect_ignored ==
The SPF record of {domain} has both an all term and redirect={target}. When all is present the redirect is ignored, which is usually not what was intended.

Keep either the all term or the redirect, not both.
See: https://www.rfc-editor.org/rfc/rfc7208#section-6.1

== spf.after_all ==
The SPF record of {domain} has terms after all ({value}). Receivers stop at all, so these terms never apply.

Move the listed terms before all, or remove them.
See: https://www.rfc-editor.org/rfc/rfc7208#section-5.1
```

```text
== dmarc.missing ==
{domain} has no DMARC record at _dmarc.{domain}. Without DMARC, receivers have no instruction to reject mail that fails SPF and DKIM, and you get no reports about who sends mail in your name.

Publish a TXT record at _dmarc.{domain}. Start with monitoring: v=DMARC1; p=none; rua=mailto:dmarc@{domain}. Read the reports for two to four weeks, then move to p=quarantine and finally p=reject.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.3

== dmarc.malformed ==
The DMARC record of {domain} is invalid ({value}). Receivers ignore an invalid record, so {domain} has no DMARC protection.

Rewrite the record so it starts with v=DMARC1, has exactly one p= (none, quarantine or reject), no repeated tags, and rua=/ruf= addresses starting with mailto:, for example: v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.4

== dmarc.multiple ==
{domain} publishes {count} DMARC records at _dmarc.{domain}. Receivers then apply no DMARC policy at all.

Keep a single TXT record starting with v=DMARC1 at _dmarc.{domain} and delete the others.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.6.3

== dmarc.p_none ==
The DMARC policy of {domain} is p=none: receivers only report failures and still deliver forged mail. This is the right first step, but it does not protect anyone.

After reading the aggregate reports and fixing your legitimate senders, change the record to p=quarantine, then to p=reject, for example: v=DMARC1; p=reject; rua=mailto:dmarc@{domain}.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.3

== dmarc.p_quarantine ==
The DMARC policy of {domain} is p=quarantine: forged mail goes to spam rather than being refused. That protects users well; p=reject is stronger.

When your reports show that legitimate mail passes, change p=quarantine to p=reject.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.3

== dmarc.sp_none ==
The DMARC record of {domain} sets sp=none, so mail forged from any subdomain (for example billing.{domain}) is still delivered even though {domain} itself is protected.

Remove sp=none (subdomains then inherit p=) or set sp=reject.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.3

== dmarc.pct_partial ==
The DMARC record of {domain} has pct={count}, so the policy applies to only {count}% of failing mail; the rest is treated as p=none.

When you are ready, remove pct= (the default is 100) or set pct=100.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.3

== dmarc.no_rua ==
The DMARC record of {domain} has no rua= address, so you receive no aggregate reports and cannot see who sends mail in your name or whether your own mail passes.

Add a reporting address, for example: rua=mailto:dmarc@{domain}. A free DMARC report service can read the reports for you.
See: https://www.rfc-editor.org/rfc/rfc7489#section-7.2

== dmarc.alignment_invalid ==
The DMARC record of {domain} has {value}; the only valid values for adkim and aspf are r (relaxed) and s (strict). Receivers fall back to relaxed or may reject the record.

Set adkim=r and aspf=r (or s for strict), or remove the tags to use the relaxed default.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.3

== dmarc.rua_unauthorised ==
The DMARC record of {domain} sends reports to {target}, but {target} does not publish {domain}._report._dmarc.{target}. Receivers must not send reports to an address that has not agreed to receive them, so you may get none.

Ask the report service to publish that authorisation record, or send reports to an address at {domain}.
See: https://www.rfc-editor.org/rfc/rfc7489#section-7.1

== dmarc.inherited ==
{domain} has no DMARC record of its own; receivers use the policy of {target} ({policy}).

Nothing to fix if that policy is what you want for {domain}. To set a different policy, publish a record at _dmarc.{domain}.
See: https://www.rfc-editor.org/rfc/rfc7489#section-6.6.3

== dkim.none_found ==
No DKIM key was found for {domain} under the {count} selectors that were tried. Either mail from {domain} is not DKIM-signed (so DMARC can rely only on SPF), or your provider uses a selector VibeScan cannot guess (Amazon SES and Postmark use random selectors).

Turn on DKIM signing in your mail provider's settings and publish the TXT record it gives you. If DKIM is already on, find the selector (s= in the DKIM-Signature header of a message you sent) and run this check again with that selector.
See: https://www.rfc-editor.org/rfc/rfc6376#section-3.6.2.1

== dkim.revoked ==
The DKIM record {selector}._domainkey.{domain} has an empty p=, which means the key was revoked, and no other working key was found. Mail signed with this selector fails DKIM.

If you still send with this selector, publish its current public key (your provider shows it). If you moved to another selector, check that one instead.
See: https://www.rfc-editor.org/rfc/rfc6376#section-3.6.1

== dkim.revoked_rotated ==
The old DKIM selector {selector} of {domain} has been revoked (empty p=), and another selector has a working key. This is normal key rotation.

Nothing to fix. You may delete the revoked record once no mail signed with it is in transit.

== dkim.key_weak ==
The DKIM key {selector}._domainkey.{domain} is only {bits} bits. Keys this short can be factored, which would let an attacker sign mail as {domain} that passes DKIM, and many receivers ignore them.

Generate a new 2048-bit key in your mail provider (or ed25519 alongside RSA), publish it under a new selector, switch signing to it, then revoke this one by setting p= to empty.
See: https://www.rfc-editor.org/rfc/rfc8301#section-3.2

== dkim.key_1024 ==
The DKIM key {selector}._domainkey.{domain} is 1024 bits, the minimum RFC 8301 allows. It is considered weak today and some providers already prefer 2048.

When convenient, rotate to a 2048-bit key under a new selector and revoke this one.
See: https://www.rfc-editor.org/rfc/rfc8301#section-3.2

== dkim.testing ==
The DKIM record {selector}._domainkey.{domain} has t=y (testing). Receivers may treat failed and passed signatures the same, so DKIM gives little protection.

Remove t=y from the record once signing works.
See: https://www.rfc-editor.org/rfc/rfc6376#section-3.6.1

== dkim.malformed ==
The DKIM record {selector}._domainkey.{domain} cannot be read ({value}). Receivers cannot verify signatures made with this selector, so DKIM fails for that mail.

Copy the record again exactly as your mail provider shows it (one TXT value starting with v=DKIM1; k=rsa; p=…) and publish it in full; long keys are often cut off when pasted into a DNS panel.
See: https://www.rfc-editor.org/rfc/rfc6376#section-3.6.1

== dkim.sha1_only ==
The DKIM record {selector}._domainkey.{domain} has h=sha1, allowing only SHA-1 signatures. RFC 8301 forbids SHA-1 for DKIM and receivers treat such signatures as failed.

Remove h= from the record (or set h=sha256) and make sure your provider signs with rsa-sha256.
See: https://www.rfc-editor.org/rfc/rfc8301#section-3.1
```

```text
== mx.null ==
{domain} publishes a null MX (0 .), which says it accepts no mail. That is correct for a domain that only sends, or sends nothing.

Nothing to fix if {domain} should receive no mail. If it sends no mail either, also publish v=spf1 -all and v=DMARC1; p=reject so nobody can send in its name.
See: https://www.rfc-editor.org/rfc/rfc7505

== mx.null_spf_open ==
{domain} says it receives no mail (null MX), but its SPF record still authorises senders ({value}). If {domain} really sends no mail, those senders can be abused to send mail in its name.

If {domain} sends no mail, replace its SPF record with v=spf1 -all and set DMARC to p=reject.
See: https://www.rfc-editor.org/rfc/rfc7505#section-4

== mx.missing ==
{domain} has no MX record, so mail sent to addresses at {domain} (including replies and bounces) cannot be delivered.

If {domain} should receive mail, publish the MX records your provider gives you. If it should not, publish a null MX (0 .).
See: https://www.rfc-editor.org/rfc/rfc7505

== mta_sts.missing ==
{domain} receives mail but has no MTA-STS record, so other servers may deliver mail to it without encryption if an attacker on the path strips STARTTLS.

Optional hardening: publish _mta-sts.{domain} TXT v=STSv1; id=<date> and host a policy file at https://mta-sts.{domain}/.well-known/mta-sts.txt (your mail provider documents both). Start with mode: testing.
See: https://www.rfc-editor.org/rfc/rfc8461

== mta_sts.malformed ==
The MTA-STS record of {domain} is invalid ({value}), so senders ignore your MTA-STS policy.

Publish exactly one TXT record at _mta-sts.{domain} of the form v=STSv1; id=20261104 (id: 1 to 32 letters or digits, changed whenever the policy changes).
See: https://www.rfc-editor.org/rfc/rfc8461#section-3.1

== mta_sts.policy_malformed ==
The pasted MTA-STS policy of {domain} is invalid ({value}), so senders ignore it.

The policy file needs version: STSv1, mode: (enforce, testing or none), at least one mx: line matching your MX hosts and max_age: in seconds (at most 31557600).
See: https://www.rfc-editor.org/rfc/rfc8461#section-3.2

== mta_sts.testing ==
The MTA-STS policy of {domain} is in testing mode: failures are only reported, not enforced.

When TLS-RPT reports show no failures, change mode: testing to mode: enforce and update the id in the _mta-sts TXT record.
See: https://www.rfc-editor.org/rfc/rfc8461#section-5

== mta_sts.disabled ==
The MTA-STS policy of {domain} has mode: none, which switches the protection off.

If this was not a deliberate step while removing MTA-STS, set mode: testing or mode: enforce and update the id in the _mta-sts TXT record.
See: https://www.rfc-editor.org/rfc/rfc8461#section-5

== tls_rpt.missing ==
{domain} has MTA-STS but no TLS-RPT record, so you never hear about senders that fail to deliver to you securely.

Publish _smtp._tls.{domain} TXT v=TLSRPTv1; rua=mailto:tls-reports@{domain}.
See: https://www.rfc-editor.org/rfc/rfc8460#section-3

== tls_rpt.malformed ==
The TLS-RPT record of {domain} is invalid ({value}), so senders send no reports.

Publish one TXT record at _smtp._tls.{domain} starting with v=TLSRPTv1; and a rua= with mailto: or https: addresses.
See: https://www.rfc-editor.org/rfc/rfc8460#section-3

== bimi.without_enforcement ==
{domain} publishes a BIMI record, but mailbox providers show a BIMI logo only when DMARC is p=quarantine or p=reject at 100%. Today the record has no effect.

Move DMARC to p=quarantine or p=reject first (and remove any pct= below 100).

== bimi.malformed ==
The BIMI record of {domain} is invalid ({value}), so no logo will be shown.

Publish default._bimi.{domain} TXT v=BIMI1; l=https://…/logo.svg (and a= if you have a certificate), exactly as your BIMI provider documents.

== header.dkim_sha1 ==
The pasted message carries a DKIM-Signature with a=rsa-sha1 from {domain}. RFC 8301 forbids SHA-1 for DKIM, so receivers treat this signature as failed.

Switch your mail provider's DKIM signing to rsa-sha256 (most do this by default; older self-hosted setups may not).
See: https://www.rfc-editor.org/rfc/rfc8301#section-3.1

== header.auth_failed ==
The receiving server reported {method}={result} for the pasted message from {domain}. One failure may be a forwarded message, but if your own mail fails, receivers may already be filtering it.

Check that the service that sent this message is listed in your SPF record and signs with a DKIM key published under {domain}.

== header.not_aligned ==
The pasted message is From: {domain}, but neither its DKIM signature domain nor its Return-Path domain ({value}) matches {domain}. Under DMARC this message fails even if SPF and DKIM pass for the provider.

In your mail provider, set up a custom sending domain (custom Return-Path or "domain authentication") and DKIM signing for {domain}.
See: https://www.rfc-editor.org/rfc/rfc7489#section-3.1
```

### 8.5 Per-record "explained" data (`email/explain.py`)

For the results cards, every evaluated record gets `terms: [{text, meaning, lookups?, rule?}]`
(≤ 40 per record) with a fixed plain-English meaning per mechanism, qualifier and tag, e.g.
`include:_spf.google.com` → "Also allows the servers listed by _spf.google.com (Google
Workspace). 1 lookup, plus 3 inside it."; `~all` → "Mail from any other server: soft fail
(usually delivered, marked suspicious)."; `p=none` → "Policy: only report failures, deliver
anyway."; `rua=mailto:d@example.com` → "Send daily summary reports to d@example.com."; DKIM
`p=` → "RSA public key, 2048 bits." Known provider includes (`_spf.google.com` Google
Workspace, `spf.protection.outlook.com` Microsoft 365, `sendgrid.net` SendGrid,
`mailgun.org` Mailgun, `amazonses.com` Amazon SES, `spf.mandrillapp.com` Mailchimp
Transactional, `zoho.com`/`zohomail.com` Zoho,
`spf.brevo.com` Brevo, `mail.zendesk.com` Zendesk, `_spf.salesforce.com` Salesforce) get the
provider name. `rule` links a term to the finding it caused, so the card highlights it.

## 9. Job design (`email/job.py`)

### 9.1 Kind, key, registration

`app/email/plugin.py::register()` (loaded by `hooks.load_plugins()`; FOUNDATION adds
`"app.email.plugin"` to `PLUGIN_MODULES`, §13 F15) calls:
- `hooks.register_job_kind("email_scan", run_email_scan)` — an **async** job function, key =
  the scan id (so the existing `/cancel` and `DELETE` paths, which cancel `scan_id`, reach it);
- `scankinds.register_scan_kind(EMAIL_KIND)` (§10.1);
- `hooks.register_inventory_step("email_domains", harvest_step, keys=("email_domains",))`.

The scan row (created by the shared endpoint, §10.1): `kind="email"`, `mode="email"`
(interface-contract vocabulary), `upload_id=None`, `project_id=None`,
`categories_json='["email_auth"]'`, `target_json` = the validated target (§10.1),
`ai_options_json` = AI off, `status="queued"`, `phase="queued"`.

### 9.2 Phases and progress

| Phase (`scans.phase`) | Band | Work |
|---|---|---|
| `queued` | 0 | API |
| `parse` | 0–10 | load target; pasted: `parse_paste`; live: settings re-check, `discover_resolvers` |
| `dns` | 10–85 | live only: the query plan (§6.3); progress = finished / planned queries (planned grows as includes appear; `ProgressBand` keeps it monotonic) |
| `evaluate` | 85–92 | `evaluate.domain(...)` per domain → `Issue`s → drafts; `persist_subject_drafts`; triage carry-over |
| `summary` | 92–99 | `compute_summary` (read-only use of M3's scoring), `summary.email`, coverage; one commit |
| `done` | 100 | `ScanEvents.done("Checked 1 domain: 3 issues")` |

Pasted mode skips `dns` (no event for it; the frontend step list hides the DNS step for
pasted scans, §11.3). All DB work runs in `asyncio.to_thread`; the DNS phase runs on the app
loop with an `asyncio.Semaphore(MAX_CONCURRENCY)` inside the budget.

Plain events written (besides per-query ones, §6.4): "Reading the pasted records: found SPF,
DMARC and 1 DKIM selector for example.com" / "Not pasted: MX, MTA-STS, TLS-RPT, BIMI";
"Looking up 3 names for example.com via 192.168.1.1"; "Checked example.com: 2 high, 1 low";
per refused name a warn. Caps: ≤ 30 plain events plus ≤ 120 query events per scan.

### 9.3 Summary and coverage

`summary = compute_summary(rows, coverage, {"scanner_errors": [], "scanner": {}})`, then:
- `coverage = {"email_auth": "ran" | "partial"}` — only the one key; email scans report no
  other categories;
- `coverage_reasons = {"email_auth": "records_not_provided" | "dns_incomplete"}` when partial
  (`records_not_provided`: a core record — SPF, DMARC or DKIM — is `not_provided`,
  `truncated` or an include is unverified in pasted mode; `dns_incomplete`: any
  `lookup_failed`/`refused`, a cap or the wall clock hit, or the opt-in turned off mid-run);
- `summary["email"]`:

```json
{"mode": "pasted",
 "domains": [{"domain": "example.com", "org_domain": "example.com",
   "records": [{"type": "spf", "name": "example.com", "state": "found", "source": "nslookup",
                "raw": "v=spf1 include:_spf.google.com ~all",
                "facts": {"lookups": 4, "lookups_exact": true, "all": "~all"},
                "terms": [{"text": "include:_spf.google.com", "meaning": "…", "lookups": 4,
                           "rule": null}],
                "finding_ids": [41]}],
   "not_checked": ["mx", "mta_sts", "tls_rpt", "bimi"],
   "selectors_tried": 0, "selectors_note": null,
   "message": {"from": "example.com", "results": [{"method": "dmarc", "result": "fail"}]}}],
 "dns": null}
```

`dns` (live): `{"resolvers": ["192.168.1.1"], "queries": 23, "capped": false, "wall_s": 1.9}`.
`finding_ids` are filled after `persist_subject_drafts` returns, before the summary commit.
Size: raw ≤ 2048 chars, ≤ 30 records and 40 terms each per domain, ≤ 5 domains.

### 9.4 Cancel, shutdown, failure

| When | User cancel (`POST /api/scans/{id}/cancel`) | `SHUTDOWN` | Exception |
|---|---|---|---|
| queued | `cancelled` at once (existing queued-cancel path; FOUNDATION verifies it works for non-`scan` kinds, §13 F4) | stays queued → `mark_interrupted` → `failed` | — |
| parse / evaluate / summary | token checked between steps and every 50 records: `cancelled`, the scan's findings deleted in the same transaction | `failed` with `INTERRUPTED_TEXT` | `failed`, findings deleted, error event, `log.exception` |
| dns | the job polls the token every 0.25 s; on set it cancels the in-flight query tasks (asyncio cancellation of `dns.asyncquery`, so the stop is ≤ 1 s, not ≤ 3 s), then as above | same | same |

The job catches its own exceptions and finishes the row itself (`failed` + error text "The
email check stopped unexpectedly." + hint "Run the check again"), so the runner's generic
handler only logs; FOUNDATION still adds the crash fallback for scan-owning kinds (§13 F3).
No partial results are kept on cancel or failure (same rule as M2 static phases): a
half-checked domain must not look like a result.

### 9.5 Re-check

"Check again" on an email result posts the stored `target` back to `POST /api/scans` with a
fresh attestation (§10.1); live mode is re-checked against the current setting. There is no
re-run of the same scan row.

## 10. API and contract additions

Every POST needs `X-VibeScan: 1` and a JSON body; `LocalOnlyMiddleware` is unchanged.

### 10.1 Creation: the shared `POST /api/scans` (FOUNDATION endpoint, M6 payload)

The FOUNDATION turns `POST /api/scans` into a kind dispatcher (§13 F2). A body without `kind`
is a code scan exactly as today (`ScanCreateIn`, untouched). With `kind: "email"`:

```json
{"kind": "email",
 "target": {"domains": ["example.com"],
            "mode": "pasted",
            "pasted": "example.com  text =\n\n\t\"v=spf1 include:_spf.google.com ~all\"\n…",
            "declared_absent": {"example.com": ["dmarc"]},
            "selectors": ["s1"],
            "source_scan_id": "01JC…"},
 "attestation": {"owned": true}}
```

`EmailTargetIn` (pydantic, `extra="forbid"`, defined in `app/email/api_models.py`, registered
with the kind):

| Field | Type / rule |
|---|---|
| `domains` | 1..5 `StrictStr`, each through `normalise_domain` (live: reserved names refused), de-duplicated, order kept |
| `mode` | `"pasted" \| "live"` |
| `pasted` | `StrictStr \| None`, ≤ 65 536 chars; required (non-empty) for `pasted`; for `live` only a header block is read from it (selectors), records in it are ignored with a warning |
| `declared_absent` | `dict[domain, list[RecordType]]`, keys must be in `domains`; pasted only |
| `selectors` | ≤ 10 per scan, selector grammar (§5.8) |
| `source_scan_id` | `StrictStr \| None` (1..64): the code scan the domains came from, kept for the link back; not validated against the DB beyond existence |

`attestation` uses the FOUNDATION's shared `AttestationIn {owned: Literal[True], retyped:
str | None = None}`. For `email`, `retyped` is not required (`requires_retype=False` on the
kind): pasted mode sends nothing and live mode only reads public DNS, unlike M5's active
probes. The statement stored with the scan is fixed: statement id `email-v1`, text "I own
these domains or I am authorised to check them."

Kind-specific validation (`EMAIL_KIND.validate(sf, target, app_settings)`), run by the
endpoint after pydantic, in this order:

| Condition | Response |
|---|---|
| `attestation.owned` missing / false | `422 attestation_required` (FOUNDATION code), hint "Tick the box to confirm you own or may check these domains" |
| a domain fails §5.8 | `422 domain_not_allowed`, message names the domain and reason ("example.local is a private name, so it cannot be looked up"), hint "Check the spelling, or paste the records instead" |
| `mode == "live"` and `allow_dns_live` false | `403 dns_live_disabled` (§6.2) |
| pasted: `parse_paste` finds nothing | `422 paste_empty` (§5.9) |
| pasted: unattributed bare values with ≥ 2 domains | `422 paste_unattributed` (§5.1) |
| `pasted` over 65 536 chars | `422 paste_too_large`, hint "Paste only the DNS records, not the whole page" |
| no worker | `503 worker_unavailable` (existing) |

Success: `202 {"scan_id": "<id>"}`; the endpoint stores the scan row, the attestation row and
submits `("email_scan", scan_id)` (FIFO, no priority).

### 10.2 M6 endpoints (`app/api/email.py`, router `prefix="/api/email"`)

The FOUNDATION adds `"app.api.email"` to `main.OPTIONAL_ROUTER_MODULES` (§13 F15); the models
live in `app/email/api_models.py`, not `schemas.py`.

```
GET  /api/email/status
  200 {live_allowed: bool,                       # allow_dns_live
       resolvers: [str],                         # [] unless live_allowed; discovery reads local config only
       resolver_error: str | null,               # "VibeScan could not find this PC's DNS resolver"
       limits: {max_domains: 5, max_queries: 120, wall_s: 60, max_paste_chars: 65536}}

POST /api/email/preview                          # parse only: no DB write, no socket
  body {domains: [str] (1..5), pasted: str (≤ 65536)}
  200 {domains: [{domain, records: [{type, name, state, source, selector, raw_preview}],
                  not_provided: [RecordType], selectors_from_headers: [str]}],
       unattributed: int, unrecognised_lines: int, warnings: [str]}
  422 validation_error | domain_not_allowed | paste_too_large

GET  /api/email/checks?domain=example.com&domain=…   (1..10 domains)
  200 {items: [{domain, scan_id, status, mode, finished_at, grade, counts: {critical, high,
                medium, low, info}}]}            # latest email scan per domain, any status but
                                                 # deleted; domains without one are omitted
```

`raw_preview` is the first 160 chars of the record. `status` reads settings and, when live is
allowed, calls `discover_resolvers()` (no packets; result cached 30 s). `checks` matches the
domain against `json_each(scans.target_json, '$.domains')` with `kind = 'email'` (SQLite JSON1,
present in Python's bundled SQLite on Windows and macOS).

### 10.3 Existing endpoints, as they apply to email scans

- `GET /api/scans`, `GET /api/scans/{id}`: email scans appear with the FOUNDATION's new
  `ScanOut.kind = "email"`, `target` (the stored target with `pasted` cut to its first 2 KiB,
  plus `pasted_chars`), `display_name` from the kind ("Email · example.com" or
  "Email · example.com +2"), `upload_id`/`project_id`/`project_name` null, `ai` null,
  `code_available` false, `categories: ["email_auth"]`.
- `GET /api/scans/{id}/findings` unchanged (filters work; `source=email`).
- `GET /api/scans/{id}/diagnostics`: `files: []`, `scanner: {}`, events (all), and the
  `dns` diagnostic is exposed through the FOUNDATION's pass-through of non-scanner diagnostic
  keys (§13 F5).
- `POST /api/scans/{id}/cancel`, `DELETE /api/scans/{id}`, `POST /api/scans/delete`: unchanged
  semantics (the attestation row cascades).
- `POST /api/scans/{id}/ai-rerun` on an email scan: `422 unsupported_mode` (M4, unchanged).
- `PATCH /api/findings/{id}`, bulk triage: unchanged.
- `GET /api/settings`: unchanged shape; `allow_dns_live` keeps its key and default.

### 10.4 Vocabulary additions (contract amendment, landed by the FOUNDATION)

- `Scan.kind`: `code | network | email` (M5 owns `network`). `Scan.mode` for email: `email`.
- `Finding.source_tool`: `email` replaces the interface contract's `emailauth` (never written by
  any code); M5 keeps `network`.
- `scans.phase` for email scans: `queued | parse | dns | evaluate | summary | done`.
- Event-only phase: `dns`.
- Job kind: `email_scan` (key = scan id); `hooks.job_scan_id("email_scan", key) == key`.
- Coverage reason codes (appended after M2's three): `records_not_provided`,
  `dns_incomplete`. Frontend copy: "some records were not pasted, so they were not checked" /
  "some DNS lookups did not finish".
- Error codes (M6): `dns_live_disabled`, `domain_not_allowed`, `paste_empty`,
  `paste_unattributed`, `paste_too_large`, `no_resolver` (scan error text, not an HTTP code).
  FOUNDATION: `attestation_required`, `unknown_scan_kind`.
- Stored summary keys: `email_domains` (code scans, §7.5), `email` (email scans, §9.3).
- Diagnostics keys: `dns` (email scans), `inventory_steps` (code scans, FOUNDATION).

## 11. Frontend (`frontend/lib/features/email/**`)

M6 owns `features/email/` (`email_form.dart`, `email_models.dart`, `email_api.dart`,
`email_results.dart`, `record_card.dart`, `domains_card.dart`, `email_copy.dart`,
`email_providers.dart`) and registers into the FOUNDATION's three slots (§13 F12). It edits
one shared file in place: the DNS tile in `features/settings/settings_page.dart` (§11.6).
All record text is shown with `escapeControlChars` in a monospace `SelectableText`, never as
a link or markdown; URLs inside records (BIMI `l=`, `rua=https://…`) are plain text.

### 11.1 New scan → Email authentication form

The FOUNDATION's kind switcher on `/scan/new` gains the tab **Email authentication** (icon
mail). `/scan/new?kind=email&domains=example.com,mail.example.com&from=<scanId>` preselects
it and prefills the form (domains are re-validated; `from` becomes `source_scan_id`).

Layout, top to bottom:
1. **Domains** — chip input, 1..5, inline validation from `normalise_domain`'s rules mirrored
   in Dart (final authority is the server). Helper text: "The domain your app sends mail from,
   e.g. example.com".
2. **How to check** — segmented control *Paste records* (default) / *Look up live*. When
   `GET /api/email/status` says `live_allowed: false`, *Look up live* is disabled and the line
   under it reads "Live lookups are off. Turn on **Allow live DNS lookups** in Settings to use
   them." with a "Settings" text button (`/settings`). When allowed: "Looks up SPF, DKIM and
   DMARC for these domains through your DNS resolver (192.168.1.1). Up to 120 lookups, logged
   in the scan." Also shown when allowed: "Also follows the SPF includes your record names,
   e.g. _spf.google.com."
3. **Paste** (paste mode) — multi-line monospace field, 64 KiB counter, with a collapsible
   "How do I get these?" panel: Windows `nslookup -type=txt example.com`,
   `nslookup -type=txt _dmarc.example.com`, `nslookup -type=txt <selector>._domainkey.example.com`,
   `nslookup -type=mx example.com`; macOS/Linux `dig TXT … +noall +answer`; "or copy the records
   from your DNS host's panel"; "or paste the headers of a message you sent (Show original in
   Gmail)". Each command has a copy button.
   **Check what I pasted** calls `POST /api/email/preview` (debounced 600 ms after typing
   stops as well) and shows, per domain, one row per record type: ✓ *Found* (source),
   ✗ *Missing* (from dig/nslookup evidence), – *Not pasted* with a checkbox "There is no such
   record" (fills `declared_absent`), ⚠ *Cut off* (PowerShell), plus "3 lines not recognised"
   and "Selector google found in the message headers — paste google._domainkey.example.com
   to check it".
4. **DKIM selectors (optional)** — collapsed; chip input; helper "Find it as s= in the
   DKIM-Signature header of a message you sent."
5. **Attestation** — checkbox "I own these domains or I am authorised to check them."
6. **Start check** — enabled when domains are valid, the box is ticked and (paste mode) the
   preview found at least one record. Errors from §10.1 show in the existing toast with the
   server's hint.

### 11.2 Code-scan results: "Sending domains found in your code"

`domains_card.dart` registers in the FOUNDATION's code-results card slot. Shown when
`summary.email_domains` is a non-empty list; placed after the verdict row, before the count
tiles. Content: title "Sending domains found in your code"; one row per domain: the domain,
confidence chip, "found in .env.example:12 (MAIL_FROM)" (+N more), provider hints ("sends via
SendGrid"), and either **Check email authentication** (no previous check) or "Last checked
3 Nov: grade B · Check again" (from `GET /api/email/checks`). The button navigates to the
email form prefilled with that domain; nothing is looked up from this card. Footer line:
"Nothing was looked up. VibeScan only checks a domain when you start a check." Hidden when the
key is absent (old scans) or `[]`.

### 11.3 Waiting screen

The FOUNDATION's generic non-code waiting shell takes a per-kind step list. Email steps:
*Reading records* (`parse`), *Looking up DNS* (`dns`, only when `target.mode == "live"`),
*Checking* (`evaluate`), *Done*. The step log shows the scan's plain events, so every DNS
query line (§6.4) is visible while it runs; Cancel works as for code scans. Pasted checks
usually finish before the first poll and go straight to results.

### 11.4 Results view for an email scan (`email_results.dart`)

Registered as the FOUNDATION's non-code results body for `kind == "email"`; the shell keeps the
verdict row (grade, counts), triage, and the findings list API.
- **Header**: "Email check · example.com" (mode chip *Pasted* / *Live*), "Check again",
  and a back link "From scan <name>" when `source_scan_id` is set.
- **Coverage line** (when `partial`): "Not checked: MX, MTA-STS, TLS-RPT, BIMI were not
  pasted" or "Some DNS lookups did not finish (2 timed out)". The verdict row never shows
  "No issues found" when coverage is partial; it shows "No issues in what was checked".
- **Per domain** a section with one **record card** per record type in the order SPF, DMARC,
  DKIM (one per selector), MX, MTA-STS, TLS-RPT, BIMI, then "This message" (headers):
  - title row: record type, owner name, state chip (*Found* / *Missing* / *Not checked* /
    *Lookup failed* / *Not looked up* / *Unverified* / *Cut off*), source ("from nslookup",
    "live, 23 ms");
  - the raw record (monospace, selectable, copy button);
  - **Explained**: a two-column list, term → meaning (§8.5); terms that caused a finding are
    highlighted with that finding's severity colour; SPF shows "DNS lookups: 7 of 10" (or "at
    least 4 of 10 — includes not checked");
  - the findings for that record, rendered with the existing `FindingRow` (Why / Fix from the
    remediation, triage buttons). Rows are fetched through the existing findings endpoint and
    grouped by `evidence.name` and `evidence.record`.
- **Lookups** (live): a collapsed "DNS lookups (23)" list from `/diagnostics` `dns.queries`.

### 11.5 Models and API client

`email_models.dart` parses `summary.email`, `summary.email_domains`, the preview, status and
checks shapes, tolerant like `core/models.dart` (unknown keys ignored, wrong types → defaults).
`email_api.dart` uses the shared `ApiClient` (`X-VibeScan` header, envelope errors).

### 11.6 Settings copy

The DNS tile (`settings_page.dart`, key `settings-dns`) keeps its title and switch; the subtitle
becomes:

> Lets an email check look up SPF, DKIM and DMARC records for the domains you enter, through
> this PC's DNS resolver. Nothing is looked up until you start a check. Off by default.

Rationale: the old copy ("for domains found in your code … nothing else leaves this machine")
promised automatic lookups that never happen and an absolute that M5's network scans make
untrue. Widget test pins the new string. When the toggle is switched on, a one-time inline
note: "DNS lookups go to your usual resolver (your router or provider) and reveal which
domains you checked, as any website visit would."

## 12. Seams with M3 and M5

**Ownership in this round** ("owns" = only that lane edits it after the FOUNDATION lands):

| Area | FOUNDATION (runs first) | M3 | M5 | M6 |
|---|---|---|---|---|
| Schema v4, `db/**` | all DDL (§13 F1) | — | — | none |
| `jobs/pipeline.py`, `intake/inventory.py` | the `run_inventory_steps` call (F9) | owns | — | none |
| `jobs/hooks.py` | inventory-step registry, `job_scan_id` mapping | read-only | read-only | registers only |
| `jobs/runner.py` | scan-owning job kinds (F3, F4) | — | — | none |
| `findings/**` | `persist_subject_drafts` (F8), `kind='code'` filters | owns (dedupe, scoring) | calls F8 | calls F8, `compute_summary` read-only |
| `app/netpolicy.py` | creates (F10) | — | owns afterwards (append-only, block-scoped) | uses; may append a DNS block with M5's review |
| `app/scankinds.py`, `POST /api/scans` dispatch | creates (F2) | — | registers `network` | registers `email` |
| `app/email/**`, `app/api/email.py`, `tests/**/email/**`, `tests/fakes/dns_server.py` | — | — | — | owns |
| `app/network/**`, `api/network.py`, `features/network/**` | — | — | owns | none |
| Frontend kind switcher, non-code shell, results card slot | creates (F12) | owns `results_page.dart` (keeps the slot) | registers | registers |
| `features/email/**` | — | — | — | owns |
| `settings_page.dart` | — | — | edits its own tile only | edits the DNS tile only |
| `core/status.dart` coverage copy | adds the two codes (F13) | — | — | none |
| `scripts/smoke_test.py` | — | — | appends its block | appends the `--email` block (§14.5) |
| `pyproject.toml` / `uv.lock` | adds `dnspython` (and M5's deps) (F16) | — | none | none |

**With M3.** M6's only touch on code scans is the `email_domains` inventory step. It reads
`ctx.files` and the read-only tree; it does not depend on M3's route inventory, analyzers or
child process. M3 must keep the `run_inventory_steps` call (one line, after its inventory
work, before scanners) and must keep `summary` keys it does not produce (as `rescore_summary`
already does, contract R7). M3's results-page rewrite (Routes section) keeps the
FOUNDATION's code-results card slot rendered after the verdict row. M3's dedupe, scoring and
carry-forward must keep ignoring `kind != 'code'` scans (F7). If M3 moves inventory work into
a child process later, the step registry is unchanged (it runs in the scan thread with the
inventory list).

**With M5.** Shared: `netpolicy` (M6 uses `OutboundBudget`, `Destination`, `EgressDenied`,
the permit logging and the test socket guard), the scan-kind registry and attestation model
(`requires_retype` differs: M5 true, M6 false), `persist_subject_drafts` (M5's subject is
`host:port[/path]`), the non-code waiting and results shells, and the "Allow live DNS lookups"
copy (M5 must not reuse `allow_dns_live` for anything; its own consent is the per-scan
attestation). M5 never resolves TXT/MX; M6 never opens TCP to anything but a resolver on port
53. Both lanes append to `smoke_test.py` in separate blocks; the lane that merges second
rebases.

## 13. Shared schema needs / shared modules (FOUNDATION, before the lanes branch)

Exactly what M6 needs; M6 tasks must not change `SCHEMA_VERSION`, `migrations.py`,
`db/models.py` or `pipeline.py`.

- **F1 Schema v4** (`SCHEMA_VERSION = 4`, `_v3_to_v4`, guarded ALTERs):
  `ALTER TABLE scans ADD COLUMN kind VARCHAR DEFAULT 'code' NOT NULL`;
  `ALTER TABLE scans ADD COLUMN target_json VARCHAR DEFAULT '{}' NOT NULL`;
  `CREATE INDEX IF NOT EXISTS ix_scans_kind_created ON scans (kind, created_at)`;
  new table `attestations` (ORM, `create_all`): `id` int pk autoinc, `scan_id` FK
  `scans.id` `ondelete=CASCADE` (indexed), `kind` str, `statement_id` str, `statement` str,
  `subjects_json` str (JSON list), `retyped` str nullable, `created_at` UTCDateTime. `DELETE`
  paths delete attestations with the scan.
- **F2 Scan-kind registry** (`app/scankinds.py`) and the `POST /api/scans` dispatch:
  `ScanKind(kind, target_model: type[BaseModel], job_kind, categories: tuple[str, ...],
  requires_attestation: bool, requires_retype: bool, statement_id, statement,
  subjects: Callable[[BaseModel], list[str]], display_name: Callable[[dict], str],
  public_target: Callable[[dict], dict], validate: Callable[[sessionmaker, BaseModel, dict],
  None])`; `register_scan_kind(spec)`, `scan_kind(kind)`. The endpoint: no `kind` or
  `"code"` → today's path; unknown kind → `422 unknown_scan_kind`; else validate `target` with
  the model (errors → `422 validation_error` envelope), check the attestation, call
  `validate`, insert scan + attestation in one transaction, `runner.submit(job_kind,
  scan_id)`.
- **F3 Scan-owning job kinds**: `register_job_kind(kind, fn, *, owns_scan=False)`; for
  `owns_scan=True` kinds the runner calls `_mark_crashed(key)` when `fn` raises, and
  `job_scan_id(kind, key)` returns `key` (so `ScanOut.waiting_for` names email scans).
- **F4 Queued cancel** for scan-owning kinds: `POST /api/scans/{id}/cancel` on a queued email
  scan removes the queue entry and marks it `cancelled` (test).
- **F5 `ScanOut` additions** (optional, defaulted): `kind: str = "code"`, `target: dict |
  None = None` (via `public_target`), `display_name` from the kind for non-code scans;
  `DiagnosticsOut.extra: dict[str, Any] = {}` carrying non-scanner diagnostic keys (`dns`).
- **F6 Plain-event window** unchanged (R39) — `dns` events are plain events.
- **F7 `kind='code'` filters**: `projects/stats.py::latest_done_scan_ids` and everything built
  on it, project detail/trend, carry-forward's previous-scan lookup, the retention sweep's
  workspace logic, and AI eligibility (`unsupported_mode`) consider code scans only.
- **F8 `findings/store.py::persist_subject_drafts(sf, scan_id, drafts, *, check=None) ->
  PersistResult`**: each draft must carry `evidence["subject"]` (str, ≤ 300 chars, else
  `ValueError`); exact-dedupe on `(source_tool, rule_id, subject)` within the batch and against
  stored rows; fingerprint `"s:" + sha1(source_tool \x1f rule_id \x1f subject)` hex; no
  cross-tool merge, no context window. Inserted columns as `persist_drafts`.
- **F9 Inventory-step registry** (§7.1): `register_inventory_step`, `run_inventory_steps`,
  `InventoryStepContext`; the pipeline call and the summary merge; diagnostic key
  `inventory_steps`; `clear_hooks()` also clears steps.
- **F10 `app/netpolicy.py`** (stdlib + asyncio):
  `Destination(ip: str, port: int, transport: Literal["udp", "tcp"])`;
  `EgressDenied(code ∈ opt_in_off|not_allowed|cap_reached|wall_exceeded|cancelled)`;
  `OutboundBudget(*, purpose: str, allowed: Collection[Destination] | Callable[[Destination],
  bool], max_ops: int, max_wall_s: float, concurrency: int, cancel: CancelToken, events:
  ScanEvents, opt_in: Callable[[], bool] | None = None, clock=time.monotonic)` with
  `permit(dest, *, label) -> AsyncContextManager[Permit]` (checks in the order cancel → opt-in
  → allowed → ops → wall; counts the op before the packet) and `Permit.outcome(result: str,
  detail: str, *, level="info")` writing one event `phase=purpose`, message
  `f"{label} → {detail} · {ms} ms"`; `budget.record() -> dict` for diagnostics; and
  `netpolicy.testing.forbid_real_sockets` (pytest fixture: patches `socket.socket.connect`,
  `connect_ex`, `sendto`, `sendmsg` to raise unless the address is `127.0.0.1`/`::1`), applied
  autouse in `tests/conftest.py`.
- **F11 `Settings.dns_resolver_for_tests: str | None = None`**
  (`VIBESCAN_DNS_RESOLVER_FOR_TESTS`), validator `127.0.0.1:<1..65535>` only, like
  `child_proxy_for_tests`.
- **F12 Frontend slots**: (a) `/scan/new` kind switcher with a registry
  `scanKindForms[kind] = (label, icon, builder(initialQuery))`, query `kind` selects the tab
  and the rest of the query is passed to the builder; (b) `/scans/:id` dispatch on
  `ScanSummary.kind`: `code` → today's pages; others → the generic shell (verdict row, Cancel,
  waiting steps from `nonCodeSteps[kind](scan)`, body from `nonCodeResults[kind]`);
  (c) `codeResultsCards`: a list of `(BuildContext, ScanSummary) → Widget?` rendered after the
  verdict row on code results; (d) `ScanSummary.kind`, `.target` (raw map) and
  `RiskSummary.raw` (the summary map) in `core/models.dart`.
- **F13 Coverage reason codes** `records_not_provided`, `dns_incomplete` appended to the
  vocabulary and to `core/status.dart` with the copy in §10.4.
- **F14 Error codes** `attestation_required`, `unknown_scan_kind`.
- **F15 Plugin wiring**: `PLUGIN_MODULES += ("app.email.plugin",)`,
  `OPTIONAL_ROUTER_MODULES += ("app.api.email",)` (missing-module rule keeps working before M6
  lands).
- **F16 Dependency**: `dnspython>=2.7,<3` in `[project.dependencies]`, `uv lock` refreshed
  once; `THIRD_PARTY_NOTICES` line (ISC). M6 never edits `pyproject.toml` or `uv.lock`.

## 14. Testing

No test ever sends a packet to a real resolver. The FOUNDATION's autouse
`forbid_real_sockets` fixture (F10) fails any non-loopback connect/send, and no M6 test calls
`discover_resolvers()` except one that monkeypatches `dns.resolver.Resolver` to a stub.

### 14.1 Pure parser and rule tests (`backend/tests/unit/email/`)

- `test_paste.py`: one fixture file per input style under `tests/fixtures/email/paste/`
  (`dig_answer.txt`, `dig_nxdomain.txt`, `nslookup_windows.txt` captured from Windows 11
  `nslookup -type=txt`, `nslookup_nxdomain.txt`, `resolve_dnsname_table.txt` incl. a
  `...}`-truncated row, `resolve_dnsname_expand.txt`, `zone_multiline.txt`, `bare_values.txt`,
  `headers_gmail.txt`, `mixed_two_domains.txt`, `garbage.txt`, `crlf_bom.txt`) → expected
  `RecordObs` lists; attribution rules; `paste_unattributed`; caps (65 537 chars, 501 lines,
  51 records); escapes `\"`, `\\`, `\059`.
- `test_spf.py` S1–S17, `test_dmarc.py` D1–D12, `test_dkim.py` K1–K12 (keys from
  `keys.json`), `test_mx_misc.py` M1–M6, `test_headers.py` H1–H4 (§5).
- `test_names.py`: IDNA (`bücher.example` → `xn--bcher-kva.example`), reserved names refused in
  live/harvest and accepted in pasted, IP literals, label rules, `registrable()` for
  `a.b.example.co.uk` → `example.co.uk`, `mail.example.com` → `example.com`.
- `test_rules.py`: every rule in §8.3 has a template in §8.4 (golden compare), placeholders
  known, any `See:` URL on the allowlist, severities/confidences/CWE match the table;
  `clean_text` strips controls and bidi; parameters capped at 120 chars.
- `test_evaluate.py`: whole-domain scenarios → rule set, coverage state and the anti-goal
  cases: (a) only SPF pasted → no `dmarc.missing`, coverage `partial`,
  `records_not_provided`; (b) include not pasted → `spf.include_unverified`, lookups "at least";
  (c) live SERVFAIL on `_dmarc` → no `dmarc.missing`, `lookup_failed`, `dns_incomplete`;
  (d) `declared_absent` DMARC → `dmarc.missing` with confidence `medium`.
- `test_explain.py`: meanings for every SPF mechanism/qualifier and every DMARC/DKIM tag;
  provider names for known includes.
- `test_harvest.py`: the `mail-vibe` fixture → `EXPECTED.yaml` (domains, confidence, evidence);
  lockfiles, tests/, node_modules/ ignored; mailbox providers, platform domains, placeholders,
  template markers and reserved names dropped; caps (2001 files, 4 MiB + 1); a 1 MiB
  single-line file finishes within 1 s (no catastrophic backtracking); `ScanCancelled` from
  `check` propagates; no socket opened.
- `test_dns_usage.py`: greps `app/email/**` and fails on `dns.resolver.resolve`,
  `.query(`, `dns.query.https`, `dns.query.tls`, `dns.query.quic`, `socket.` and
  `getaddrinfo`.

### 14.2 Live mode against a fake DNS server (`backend/tests/fakes/dns_server.py`)

`FakeDns(zone: dict[(name, rdtype), Behaviour])`: a threaded UDP **and** TCP server on
`127.0.0.1:0` (same port number for both), built with `dns.message.from_wire` /
`make_response`. Behaviours: `answer(*txt or mx)`, `nxdomain()`, `nodata()`, `servfail()`,
`refused()`, `drop()` (timeout), `truncate_then_tcp(*txt)`, `cname(target)`,
`wrong_id_then_answer()`, `delay(s, then)`. It records every query `(transport, name, type)`.
Tests set `Settings(dns_resolver_for_tests=f"127.0.0.1:{port}")` and lower `QUERY_TIMEOUT_S`
to 0.2 / `NAME_LIFETIME_S` to 0.6.

`tests/unit/email/test_live.py` and `tests/integration/test_email_live.py` cover: the full
plan for one domain (exact query list asserted, in order classes of §6.3); SPF include chain of
depth 12 stops at depth 10 / lookup 11; loop `a → b → a`; void lookups; TC → TCP retry;
SERVFAIL/timeout → `lookup_failed`, never `missing`; wrong-id reply ignored; CNAME answer
recorded; wildcard zone → no selector guessing; `MAX_QUERIES_PER_SCAN` lowered to 5 → capped,
`dns_incomplete`, warn event; wall clock lowered → stops; cancel during a `delay` → `cancelled`
within 1 s and no findings; opt-in switched off mid-run (settings row flipped by the test) →
remaining queries denied, warn event; every packet the fake saw has exactly one `dns` event
(and vice versa); reserved include target never reaches the fake; a closed `127.0.0.1` port as
the only resolver → `lookup_failed` without an exception (covers Windows
`ConnectionResetError`).

### 14.3 API and job integration (`tests/integration/test_email_api.py`)

Through the real app with `TestClient` and the real runner: pasted `v=spf1 +all` for
`example.com` → `202`, scan `done`, one `critical` `vibescan.email.spf.all_pass` finding with
`source_tool == "email"`, `file is None`, `summary.email` card data, coverage `partial`;
`mode: "live"` with the setting off → `403 dns_live_disabled` and the fake saw nothing; with
the setting on → done, events with phase `dns`; missing attestation → `422
attestation_required`; `example.local` live → `422 domain_not_allowed`; two domains with bare
values → `422 paste_unattributed`; preview endpoint shapes; `GET /api/email/checks`; cancel of
a queued email scan; DELETE removes findings, events and the attestation; an email scan does
not change `/api/stats/overview` or any project's grade; triage carry-over between two email
scans of the same domain; AI re-run → `422 unsupported_mode`; restart with a running email
scan → `failed` (`mark_interrupted`).

### 14.4 Code-scan harvesting integration

`run_scan` on `mail-vibe.zip` → `summary.email_domains` equals `EXPECTED.yaml`; the scan's
coverage for `email_auth` stays `n/a`/`not_applicable`; zero sockets (guard); harvesting
raising (monkeypatched) → scan still `done`, warn event, `diagnostics.inventory_steps`.

### 14.5 Egress smoke (`scripts/smoke_test.py`, appended block)

With `--check-egress`, the smoke script also starts a stdlib UDP+TCP sink on `127.0.0.1` and
passes it as `VIBESCAN_DNS_RESOLVER_FOR_TESTS`. After the code scan (which harvests domains)
it runs a pasted email check (`v=spf1 +all`, expects one critical) and asserts the sink
received **0** datagrams and 0 TCP connections; it then asserts `POST /api/scans` with
`mode: "live"` answers `403 dns_live_disabled` (fresh data dir, setting off). Output adds
`EMAIL OK` / `EMAIL FAILED: <reason>`; the existing `EGRESS OK (0 connections)` line covers
both sinks.

### 14.6 Frontend (`frontend/test/features/email/`)

Widget tests with the fake `ApiClient`: form with live disabled (copy, Settings link, segment
disabled); live allowed (resolver shown); preview chips for found / missing / not pasted /
cut off and the "There is no such record" toggle feeding `declared_absent`; Start disabled
until the box is ticked; prefill from `/scan/new?kind=email&domains=…&from=…`; code results
domains card (hidden without the key, checked/unchecked rows, footer copy); email results
with record cards, explained terms highlighting, partial coverage copy (never "No issues
found"); Settings DNS subtitle string pinned.

### 14.7 Windows

All backend tests run on `windows-latest` in CI unchanged: the fake DNS server binds
`127.0.0.1` only (no firewall prompt), uses port 0, and closes sockets in `finally`; paths in
harvesting fixtures use `/` and are compared after the inventory's normalisation;
`nslookup_windows.txt` is a CRLF capture; one test asserts `discover_resolvers()` with a
stubbed `Resolver` on every OS. Manual check on the brother's PC (§15 item 9).

## 15. Acceptance

M6 is done when, on the merged head:

1. Product spec §19.7: a pasted `v=spf1 +all` for a domain gives a CRITICAL
   `vibescan.email.spf.all_pass` finding with the §8.4 remediation; live mode is refused
   (`403 dns_live_disabled`) until the Settings toggle is on.
2. Pasting Windows `nslookup -type=txt` output for the apex, `_dmarc` and one selector of a
   real-looking domain produces the expected cards and findings, and the results say which
   record types were not checked (coverage `partial`), never "No issues found".
3. With the toggle on, a live check of the owner's own domain on the dev Mac finishes in under
   10 s, shows every DNS lookup in the step log and in diagnostics, and stays within the caps
   (§6.3); turning the toggle off mid-check stops further lookups.
4. A code scan of `mail-vibe.zip` lists its sending domains in "Sending domains found in your
   code" with file/line evidence; no DNS packet is sent (egress smoke green); "Check email
   authentication" opens the prefilled form.
5. Every rule in §8.3 is reachable by at least one test vector; every anti-goal in §2 has a
   test (§14.1 evaluate cases, §14.2 opt-in/caps, §14.5 smoke).
6. Email scans never change dashboard numbers, project grades or carry-forward of code scans.
7. `cd backend && uv run pytest -q`, `uv run ruff check .`, `uv run ruff check ../scripts`,
   `uv run ruff format --check .` clean; CI green on ubuntu and windows-latest incl. Flutter
   analyze/tests and the web build; no committed web bundle from the lane (R37 rule: one
   rebuild after merge).
8. M6 diff touches no file outside its ownership (§12) except the Settings DNS tile and the
   appended smoke block.
9. Manual, on the brother's Windows PC: paste `nslookup` output, run a pasted check; turn on
   the toggle and run a live check; Windows Defender Firewall shows no prompt.

## 16. Left to the builder, and decisions open to overrule

**Left to the builder** (decide in the plan, record in the task notes):
- Exact regexes beyond those given (the grammars, caps and test vectors are binding); the
  explained-term wording for rarer tags (`fo`, `rf`, `ri`, `n=`, `s=`).
- Whether `evaluate.py` is one module or split per record type; how `Lookup` is shared
  between pasted and live (one protocol, two implementations is the expected shape).
- The `dnspython` exact lower bound once the lock is refreshed (≥ 2.7 required for the
  `dns.asyncquery` API used).
- Visual layout of record cards within the design-pass system (`VsColors`, `VsText`,
  glass), the icon for the kind tab, the debounce value for preview.
- Whether the "Lookups" list on results reads `/diagnostics` or the event list.
- Ordering of the provider-hint selector lists.

**Decisions most worth the owner's review** (each is a judgement call made without a
brainstorm):
1. `dnspython` as a normal dependency instead of a hand-written stdlib resolver or an optional
   extra (§6.1).
2. The shared `POST /api/scans` with `kind: "email"` and an async job, replacing the product
   spec's synchronous `POST /api/email-auth` (§3.1, §10.1).
3. `source_tool = "email"` replacing the contract's `emailauth` (§10.4).
4. Harvesting as a FOUNDATION post-inventory step merged into the summary before `done`,
   rather than an after-summary hook or an edit to M3's inventory (§7.1).
5. Pasted mode never infers "missing": absence needs dig/nslookup evidence or the explicit
   "There is no such record" toggle (§5.0); so a lone pasted SPF yields `partial` coverage.
6. Attestation checkbox required for both modes, but no retyping for email (§10.1).
7. Live mode follows SPF includes, the DMARC parent domain and external report authorisation
   (all named by the user's own records), capped at 120 queries / 60 s (§2, §6.3).
8. DKIM empty `p=` is HIGH only when no other working selector exists (§3.1).
9. No public-suffix list: a built-in multi-label suffix heuristic (§5.8).
10. Email scans have no project (`project_id` NULL) and do not count in dashboard or project
    numbers (§9.1, §13 F7).

## 17. Backlog (not M6)

- MTA-STS policy fetch over HTTPS (would be HTTP egress; needs its own opt-in) and BIMI SVG /
  VMC validation.
- Code-level email rules from product spec §9 row 12 (`email-header-injection`,
  `password-reset-link-from-host-header`, `smtp-credentials-hardcoded`) → M3 custom rules or a
  later milestone; they would make `email_auth` coverage on code scans `ran`.
- DMARC aggregate report (XML/zip) upload and summary.
- DNSSEC validation (AD bit reporting) and DANE/TLSA for MX hosts; STARTTLS checks of MX hosts
  (M5 territory).
- Vendored public-suffix list (MPL-2.0) if the heuristic proves wrong for real users.
- "Check all" for every harvested domain in one scan from the code-results card.
- Email scans grouped under the project they were harvested from (needs a project-level
  "domains" view and a ruling on grades).
- Exports (JSON/MD/SARIF, M7) for email scans: SARIF has no natural location for DNS records;
  needs a ruling (logical locations).
- AI explanations of email findings (M4 non-goal).
