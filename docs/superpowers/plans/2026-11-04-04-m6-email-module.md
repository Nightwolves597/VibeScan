# M6 Email Authentication Module Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A new `email` scan kind that explains a domain's SPF, DMARC, DKIM, MX, MTA-STS, TLS-RPT and BIMI records from pasted text (offline, default) or from capped, logged live DNS lookups (only with `allow_dns_live` on), plus sending-domain harvesting on every code scan and the web UI for all of it.

**Architecture:** Everything lives in `backend/app/email/` (pure parsers and rules, a pasted-text reader, a live resolver on `dnspython` inside a `netpolicy.egress_session`, the harvesting post-inventory step, the job and the kind's `validate_payload`), `backend/app/api/email.py` (status / preview / checks) and `frontend/lib/features/email/`. The kind is registered from `app/email/plugin.py::register()` through the foundation's `kinds.register_scan_kind`, which also registers the owning job kind `email_scan`; harvesting is registered with `hooks.register_post_inventory`. Evaluation is pure: the live phase only fills an `Observations` table, and the same evaluator runs over pasted or live observations.

**Tech Stack:** Python 3.13, FastAPI, SQLAlchemy 2.1 (SQLite), pydantic 2, asyncio, `dnspython>=2.7,<3` (added by the foundation, R82), pytest + pytest-asyncio (`asyncio_mode = "auto"`), ruff; Flutter 3.47.7 / Dart 3.13.5 (CI only), Riverpod 3, go_router, `http/testing.dart`. No new packages on either side.

**Spec:** `docs/superpowers/specs/2026-11-04-vibescan-m6-email-module-design.md`. **Binding:** `docs/superpowers/plans/2026-11-04-00-m3-m5-m6-contract.md` (R50–R89; R1–R49 of the earlier contracts still bind) — it wins over the spec. **Consumed, never re-implemented:** `docs/superpowers/plans/2026-11-04-01-m3-m5-m6-foundation.md` FN2-01..FN2-06, by the names in their Interfaces blocks: `kinds.CreateContext`, `AttestationRecord`, `ScanPlan`, `register_scan_kind`, `scan_kind`; `hooks.JobContext`, `owns_scan`, `job_scan_id`, `PostInventoryContext`, `register_post_inventory`; `events.EgressRow`, `ScanEvents.egress`; `attest.check_attestation`, `ATTESTATION_TEXTS`; `netpolicy.check_target`, `dns_live_allowed`, `EmailCaps`, `EMAIL_CAPS`, `EgressDenied`, `egress_session`, `log_egress`; `store.persist_subject_drafts`, `subject_fingerprint`; `coverage.EMAIL_REASON_CODES`; `Settings.dns_resolver_for_tests`; `tests/conftest.py` `no_real_network` + `reset_netpolicy`; `seed_scan(kind=, target=)`; frontend `ScanKindUi`, `KindStep`, `kScanKinds`, `kCodeResultsCards`, `AttestationPanel`, `AttestationValue`, `NonCodeResultsShell`, `nonCodeFindingsProvider`, `ApiClient.createKindScan`, `ScanSummary.kind/target/email/isCode`, `RiskSummary.raw`, `fakeScan(kind:, target:, email:)`. History: `docs/superpowers/plans/REVIEW-NOTES.md`, `docs/superpowers/BACKLOG.md`.

## Global Constraints

- **Lane.** `feat/m6-lane`, branched from `plan/m3-m5-m6` after FN2-06 is green. Task branches `feat/m6-lane-<task id>` (e.g. `feat/m6-lane-M6-B03`). Backend ids `M6-B..`, frontend `M6-F..`. Before any `git push` or `gh` call, `git remote get-url origin` must print `https://github.com/muhammadumer-waheed/vibescan.git`.
- **Ownership (contract table).** M6 creates/edits only: `backend/app/email/**`, `backend/app/api/email.py`, `backend/tests/unit/email/**`, `backend/tests/integration/test_email_*.py`, `backend/tests/fakes/dns_server.py`, `backend/tests/fixtures/email/**`, `backend/tests/fixtures/projects/mail-vibe/**`, the M6 entries in `scripts/smoke_test.py`'s pre-seeded `EXTRA_SMOKES` (R91: `run_email_smoke` and `UdpSink` only — no argparse or `main()` edits), `frontend/lib/features/email/**` (replacing the foundation stub `email_kind.dart`), `frontend/test/features/email/**`. **Never** touch: `jobs/pipeline.py`, `intake/inventory.py`, `jobs/hooks.py`, `jobs/kinds.py`, `jobs/runner.py`, `jobs/events.py`, `app/network/**`, `app/netpolicy.py` and `netpolicy_data/`, `app/attest.py`, `db/**`, `SCHEMA_VERSION`, `findings/**`, `api/scans.py`, `api/schemas.py`, `api/serializers.py`, `main.py`, `config.py`, `pyproject.toml`, `uv.lock`, `.github/workflows/ci.yml`, `settings_page.dart`, `core/**`, `features/scan_kinds/**`, `results_page.dart`, `backend/static/web/**`. A need outside these files is a contract amendment, not a lane edit.
- **Backend gates** (every backend task; "the gates"): `cd backend && uv run ruff format . && uv run pytest -q && uv run ruff check . && uv run ruff check ../scripts && uv run ruff format --check .` — all clean. Ruff line length 100, rules `E F I B UP`, tests exempt from E501 only. Snippets below show names, inputs and assertions, not final layout.
- **No real network, ever.** The foundation's autouse `no_real_network` fixture stays on, and every fake-DNS test (M6-B02, B08, B11, B12) also runs under the shared datagram-aware guard `tests/netguard.py` (R100; use the fixture/helper it exports, by its names) instead of relying on the `socket.connect` patch; live tests talk only to `FakeDns` on `127.0.0.1` through `VIBESCAN_DNS_RESOLVER_FOR_TESTS=127.0.0.1:<port>`; `discover_resolvers()` is only ever called with a stubbed `dns.resolver.Resolver` or with that setting. A test failing with `RealNetworkBlocked` is a defect in the code, never a reason to widen the guard.
- **Offline by default (spec §2 anti-goals).** Pasted mode, preview, harvesting, `/api/email/status` and `/api/email/checks` open no socket. Live mode queries only the named domains, the fixed sub-names (`_dmarc.`, `<sel>._domainkey.`, `_mta-sts.`, `_smtp._tls.`, `default._bimi.`, `<d>._report._dmarc.<rua>`) and the SPF/DMARC targets the named domain's own records point to; every name passes `netpolicy.check_target("email", name)` first.
- **`dnspython` use (spec §6.1, enforced by M6-B13's grep test).** Allowed in `app/email/**`: `dns.message.make_query`, `dns.name.from_text(..., origin=dns.name.root)`, `dns.asyncquery.udp`, `dns.asyncquery.tcp`, `dns.rdatatype`, `dns.rcode`, `dns.flags`, `dns.exception`, and `dns.resolver.Resolver(configure=True)` only inside `live.discover_resolvers()` to read `.nameservers`. Also allowed (as built, R100): subclassing `dns.asyncbackend.DatagramSocket` in `live.py` (`_ConnectedUdp`), which hands the UDP query a datagram endpoint connected to the resolver through `remote_addr`, so the shared no-real-network guard sees every datagram (`ALLOWED_EXTRA` in `tests/unit/email/test_dns_usage.py`). Never `dns.resolver.resolve`/`query`/`resolve_address`, `dns.query.https`/`tls`/`quic`, zone transfers, `socket.` or `getaddrinfo`. M6 never imports `cryptography`.
- **Caps live in `netpolicy` (R70).** `app/email/**` reads `netpolicy.EMAIL_CAPS` through the module attribute at call time (`from app import netpolicy`; allowed by R73), so tests lower a cap with `monkeypatch.setattr(netpolicy, "EMAIL_CAPS", dataclasses.replace(netpolicy.EMAIL_CAPS, max_queries_per_scan=5))`. Values: 5 domains, 120 queries/scan, 40/domain, concurrency 8, wall 60 s, UDP timeout 3.0 s, name lifetime 8.0 s, 2 attempts, TCP 4.0 s, SPF depth 10, SPF lookups 10, 24 selectors, 2 rua-auth lookups, EDNS 1232.
- **Text limits (spec §5, §5.9).** Paste ≤ 65 536 chars, ≤ 500 lines, ≤ 50 records; a record value ≤ 4096 chars; ≤ 64 terms/tags per record; every string reaching a finding, an event or `summary.email` passes `model.clean_text` (forbidden controls of `textcheck.FORBIDDEN_CONTROLS` except `\t` → `"\ufffd"`); caps raw 2048 (summary), snippet 400, template param 120.
- **Events.** One `log_egress(...)` row per packet sent (R72), nothing else in the egress bucket; plain events ≤ 30 per email scan. Denied, capped and refused queries send no packet and are plain `warn` events.
- **Frontend.** Flutter runs only in GitHub CI; never install or run `flutter`/`dart` locally. Each frontend task pushes `feat/m6-lane-<id>` **once with its tests and code together**, then at most two fix pushes (≤ 3 CI push runs per task); task-branch runs do format + analyze + test only (R83); the lane branch `feat/m6-lane` builds web. Nothing under `backend/static/web/**` is committed (R37). Requests only through `ApiClient` (`requestJson` / `createKindScan`); every server string through `escapeControlChars`, rendered with `Text`/`SelectableText`; no link detection on record text; colour never the only signal; targets ≥ 44 px.
- **CI budget (R84).** 2,000 billable minutes a month, Windows at 2×; full six-job run ≈ 28, frontend-only ≈ 5, `scope: backend` dispatch ≈ 20. **M6 cap: 300.** Backend tasks use local gates only (a backend task push costs ≈ 1). Planned spend: ≤ 3 runs × 4 frontend tasks (≤ 60), one mid-lane `gh workflow run ci.yml --ref feat/m6-lane -f scope=backend` after M6-B11 merges (≈ 20, proves FakeDns and the live tests on windows-latest), one full run at lane end (≈ 28). At 240 minutes (80 %) stop pushing task branches and report to the controller.
- **Commits.** One per task's Commit step; the plan gives the subject only (the implementer adds the trailers). Conventional prefixes.

## Plan decisions (where the contract overrides the spec, or both are silent; overrule here)

1. **Registration (R59, R74):** `plugin.register()` calls `kinds.register_scan_kind("email", validate_payload=kind.validate_payload, start_job=job.run_email_scan, result_shape=kind.result_shape, public_target=kind.public_target)` (this also registers `email_scan` with `owns_scan=True`) and `hooks.register_post_inventory("email_domains", harvest.harvest_step, keys=("email_domains",))`. Not the spec's `scankinds.EMAIL_KIND` / `register_inventory_step`.
2. **Attestation (R56–R58):** body `{owned, text_version: "email-v1", retyped: null, confirmed_public: false}` checked first with `attest.check_attestation("email", body.get("attestation"))`; stored as `AttestationRecord(target=",".join(domains), retyped=None, confirmed_public=None, text_version="email-v1")`. Errors `422 attestation_required`, `409 attestation_outdated` come from the foundation.
3. **Egress (R68, R71, R72):** no `OutboundBudget`/`permit`; the live phase runs inside `netpolicy.egress_session("email", scan_id, cancel=..., limits={"queries": caps.max_queries_per_scan}, concurrency=caps.max_concurrency, wall_s=caps.wall_s, opt_in=OptIn(sf))`; each packet is `session.check()` → `session.count("queries")` → `async with session.slot()` → send → `netpolicy.log_egress(events, "email", ip, port, "udp"|"tcp", outcome=..., purpose="dns", ms=..., detail=...)`. The per-domain cap (40) is counted in `live.py`.
4. **Opt-in reader (R96):** the contract's `read_settings_cached()` is replaced by M6's sanctioned `live.OptIn(sf, ttl_s=1.0)`, a callable returning `dns_live_allowed(read_settings(sf))` cached for `ttl_s`.
5. **Cancel of in-flight queries:** each query runs as an `asyncio.Task` tracked with `session.track(_TaskCloser(task))`; the session's watcher closes it within one 0.25 s poll (its `close()` calls `loop.call_soon_threadsafe(task.cancel)`), so a cancel stops a stuck UDP wait in ≤ 1 s.
6. **Crash path (R62):** the job does not catch generic exceptions; the runner's `_mark_crashed(key, CHECK_AGAIN_HINT)` fails the row and deletes its findings. Per-record evaluation errors are caught in `evaluate.py` (record `unverified`, warn event; spec §5.9).
7. **Host bits in `ip4:`/`ip6:`** are not `spf.syntax` (receivers accept them); they appear as an explained-term note only.
8. **`spf.wide_network`:** `ip4` prefix ≤ 15 or `ip6` prefix ≤ 31 (S7 `/8`, S8 `/16` hit; `ip4:198.51.0.0/16` does not).
9. **`dkim.key_1024`:** 1024 ≤ bits < 2048; `dkim.key_weak`: bits < 1024; none at ≥ 2048.
10. **`spf.lookups_near_limit`:** count 9 or 10 (exact, or a lower bound ≥ 9); `spf.too_many_lookups`: ≥ 11. A walk stopped by a cap reports `"at least N"`.
11. **Subject (R67, R94):** `evidence["subject"] = issue.name` plus `"#" + params["target"]` when the issue has a target, capped at 300 chars with a hash tail; header issues use `name = "message:<domain>"`. `target.label` is capped at 120 chars (R94).
12. **DMARC of a sub-domain** missing with the parent not provided → no finding, record `unverified` (coverage partial). Pasted MX `missing` → shown, no `mx.missing` (spec §5.5: pasted is presence only). PowerShell-truncated records → `truncated`, no finding, coverage partial.
13. **Coverage reason** when both apply: `dns_incomplete` wins over `records_not_provided`.
14. **`EXPECTED.json`** replaces the spec's `EXPECTED.yaml` (no YAML parser is a dependency).
15. **Results UI (R81):** the shell already lists every finding as a `FindingRow` (Why / Fix / triage); record cards show the record, its explained terms and its issues as severity-tagged title lines (from `nonCodeFindingsProvider`), not a second `FindingRow`.
16. **"Check again"** opens the email form prefilled (`/scan/new?kind=email&domains=…&mode=…&from=…`): the attestation must be ticked again (R56) and pasted text is pasted again.
17. **Waiting steps:** `parse` "Reading records", `dns` "Looking up DNS" (live only), `evaluate` "Checking", `summary` "Writing the results", `done` "Done" (the shell marks the step whose phase matches; without a `summary` step it would fall back to step 0).
18. **Kind label** "Email" (contract stub label), icon `Icons.mail_outline`.
19. **Errors in the form** show inline under Start (`ApiException.display`, key `email-error`); the app has no toast for create errors.
20. **Smoke (R91):** the pre-lane task already ships the `--email`/`--network` flags, `EXTRA_SMOKES` and the `--check-egress`-implies-both flow; M6 only registers `run_email_smoke` and its `UdpSink` there.

## Review Focus

1. **SPF redirect loop** — `shop.dev` `v=spf1 redirect=_spf.shop.dev`, `_spf.shop.dev` `v=spf1 redirect=shop.dev` → exactly `spf.include_loop` (target `shop.dev`), no `spf.no_all`, no exception, walk terminates (M6-B01 `test_redirect_loop_is_a_loop_not_a_hang`).
2. **DMARC split across TXT strings** — dig `"v=DMARC1; p=rej" "ect; rua=mailto:d@shop.dev"` and a Windows nslookup block with two indented strings → one value `v=DMARC1; p=reject; rua=mailto:d@shop.dev`, no `dmarc.malformed`; live: one RR with two character-strings joins the same way (M6-B05 `test_dmarc_split_across_strings_joins_without_separator`, M6-B08 `test_multi_string_txt_answer_is_joined`).
3. **IDN domain** — `Bücher.de` typed in the form → stored and queried as `xn--bcher-kva.de` (de-duplicated with its lower-case twin), label `"Email · xn--bcher-kva.de +2"` for three domains (M6-B01 `test_idna`, M6-B10 `test_idn_domain_is_stored_as_its_a_label`).
4. **DKIM key with whitespace-folded base64** — `p=` split by spaces, a newline and a tab (zone-panel copy) → decoded, 2048 bits, no finding (M6-B03 `test_whitespace_folded_key_is_read`).
5. **Live lookup timing out on query 3 of 10** — the third planned name never answers → that record `lookup_failed` ("timed out", never `missing`), the other names still answered and evaluated, two `timeout` egress rows (both attempts) for it, coverage `partial` / `dns_incomplete`, scan `done` (M6-B08 `test_a_timeout_on_one_name_fails_only_that_record`).

## File structure

```
backend/app/email/__init__.py      docstring only (importing registers nothing)
backend/app/email/model.py         RecordType/State/Source, RecordObs, Issue, Observations, limits, clean_text
backend/app/email/names.py         normalise_domain/target, NameRefused, owner_name, selectors, registrable
backend/app/email/spf.py           parse_spf, spf_walk, spf_issues (RFC 7208)
backend/app/email/dmarc.py         parse_dmarc, dmarc_issues, DmarcPolicy (RFC 7489)
backend/app/email/dkim.py          DER reader, rsa_bits, parse_dkim, dkim_issues (RFC 6376/8301/8463)
backend/app/email/mx.py, mtasts.py, tlsrpt.py, bimi.py    small record checks
backend/app/email/headers.py       pasted header block: HeaderFacts, selectors, header_issues
backend/app/email/paste.py         parse_paste: dig / nslookup / Resolve-DnsName / zone / bare / headers
backend/app/email/rules.py         RULES table, exact remediation, to_draft
backend/app/email/explain.py       plain-English terms per record, provider names
backend/app/email/evaluate.py      evaluate_domain, coverage_for, email_block
backend/app/email/selectors.py     COMMON_SELECTORS, PROVIDER_SELECTORS
backend/app/email/live.py          discover_resolvers, OptIn, query plan, run_live
backend/app/email/harvest.py       harvest, harvest_step (post-inventory)
backend/app/email/api_models.py    request/response models
backend/app/email/kind.py          validate_payload, public_target, result_shape, label_for
backend/app/email/job.py           run_email_scan, carry_triage
backend/app/email/plugin.py        register()
backend/app/api/email.py           GET /api/email/status, POST /api/email/preview, GET /api/email/checks
backend/tests/fakes/dns_server.py  FakeDns (UDP+TCP, 127.0.0.1), behaviours, fake_dns fixture
frontend/lib/features/email/{email_models,email_api,email_copy,email_form,email_results,record_card,domains_card,email_kind}.dart  (providers live in the file that uses them)
```

---

### Task M6-B01: Shared shapes, names and the SPF parser/evaluator (pure, no I/O)

**Files:**
- Create: `backend/app/email/__init__.py` (`"""Email authentication module (M6)."""`), `backend/app/email/model.py`, `backend/app/email/names.py`, `backend/app/email/spf.py`, `backend/tests/unit/email/__init__.py` (`"""Email module unit tests."""`)
- Test: `backend/tests/unit/email/test_names.py`, `backend/tests/unit/email/test_spf.py`

**Interfaces:**
- Consumes: `app.textcheck.FORBIDDEN_CONTROLS`; `app.netpolicy.check_target` (pure, R73).
- Produces (`model.py`):
  - `RecordType = Literal["spf","dmarc","dkim","mx","mta_sts","mta_sts_policy","tls_rpt","bimi"]`; `RECORD_TYPES` (that order); `CORE_RECORDS = ("spf","dmarc","dkim")`; `RecordState = Literal["found","missing","not_provided","lookup_failed","unverified","truncated","refused"]`; `Source = Literal["pasted","dig","nslookup","powershell","header","declared_absent","live"]`.
  - `@dataclass(frozen=True) RecordObs(type: RecordType, name: str, state: RecordState, source: Source, values: tuple[str, ...] = (), selector: str | None = None, note: str | None = None, query: Mapping[str, object] | None = None)` — `name` absolute, lower-case, no trailing dot; `query` = `{rcode, ms, resolver}` (live only).
  - `@dataclass(frozen=True) Issue(rule: str, domain: str, record: RecordType, name: str, params: Mapping[str, str], raw: str, source: Source = "pasted", state: RecordState = "found", selector: str | None = None, terms: tuple[str, ...] = ())` — `rule` without the `vibescan.email.` prefix; `terms` = the record's term texts that caused it.
  - `class Observations`: `__init__(records: Iterable[RecordObs])` (last per `(type, name, selector)` wins), `get(rtype, name, selector=None) -> RecordObs | None`, `of_type(rtype, domain) -> list[RecordObs]` (owner equal to or under `domain`, insertion order), `all() -> list[RecordObs]`, `with_records(records) -> Observations`.
  - `MAX_PASTE_CHARS = 65_536`, `MAX_LINES = 500`, `MAX_RECORDS = 50`, `MAX_VALUE_CHARS = 4096`, `MAX_TERMS = 64`, `RAW_SUMMARY_MAX = 2048`, `SNIPPET_MAX = 400`, `PARAM_MAX = 120`; `clean_text(text: str, limit: int) -> str`.
- Produces (`names.py`): `class NameRefused(ValueError)` with `.code ∈ {"invalid_name","ip_literal","reserved_name"}`, `.name` (input, cleaned, ≤ 80 chars), `.message = f"{name} {REFUSAL_TEXT[code]}"`; `REFUSAL_TEXT = {"invalid_name": "is not a valid domain name", "ip_literal": "is an IP address, not a domain", "reserved_name": "is a private name, so it cannot be looked up"}`; `normalise_domain(text: str, *, live: bool) -> str`; `normalise_target(text: str) -> str` (a name taken from a record: `normalise_domain(live=True)` rules, but one leading `_` label allowed, e.g. `_spf.google.com`); `SELECTOR_RE` (spec §5.8 regex), `valid_selector(s: str) -> bool` (each label ≤ 63); `OwnerPrefix = Literal["apex","dmarc","dkim","mta_sts","tls_rpt","bimi","report"]`; `owner_name(domain, prefix, *, selector=None, rua_domain=None) -> str` (invalid selector → `ValueError`); `MULTI_LABEL_SUFFIXES: frozenset[str]` (spec §5.8 list verbatim plus the `gov./edu./ac.<cc>` rule in `registrable`); `registrable(domain: str) -> str`; `is_under(name: str, domain: str) -> bool`.
- Produces (`spf.py`): `@dataclass(frozen=True) SpfTerm(text, kind, qualifier, value: str | None, prefix: int | None = None, note: str | None = None)` (`kind ∈ all include a mx ptr ip4 ip6 exists redirect exp modifier invalid`; `note` e.g. `"host bits set"`); `@dataclass(frozen=True) SpfRecord(raw, terms: tuple[SpfTerm, ...], errors: tuple[str, ...], all_qualifier: str | None, redirect: str | None, lookup_terms: int, length: int, macros: tuple[str, ...], after_all: tuple[str, ...])`; `is_spf(value) -> bool` (`v=spf1` then end or a space, case-insensitive); `parse_spf(value) -> SpfRecord`; `@dataclass(frozen=True) SpfWalk(lookups: int, exact: bool, loops: tuple[str, ...], missing: tuple[str, ...], unverified: tuple[tuple[str, str], ...], void: tuple[str, ...], effective_all: str | None, per_include: Mapping[str, int], permerror: bool)`; `lookup_text(walk) -> str` (`"4"` / `"at least 4"`); `spf_walk(domain, obs: Observations) -> SpfWalk | None` (None without exactly one valid apex record); `spf_issues(domain, obs, *, live: bool) -> list[Issue]`; `include_targets(record: SpfRecord) -> list[str]` (include + followed-redirect targets without macros, in order; paste and live use it).

Rules the tests pin (spec §5.2): include/a/mx/ptr/exists/redirect count one lookup each across the tree; all/ip4/ip6/exp count 0; a redirect ignored because `all` exists counts 0; a macro domain-spec counts 1 and is never followed; expansion stops when the count reaches 11 or at depth 10 (`exact=False`). An include target whose obs is `missing`, or `found` without a `v=spf1` value → `spf.include_missing` (live `missing` is also a void lookup); target not available (no obs, `not_provided`, `refused`, `lookup_failed`, `truncated`) → `spf.include_unverified`, `value` = obs `note` if set, else `"not pasted"`, and `exact=False`. A target already on the current path → `spf.include_loop`, not expanded. A loop or include_missing sets `permerror` and suppresses `spf.no_all`. `redirect=` with an `all` term → `spf.redirect_ignored`, not followed; without `all` the redirect target's effective `all` applies. Terms after `all` → `spf.after_all`. Apex obs `missing` → `spf.missing`; `not_provided` / PowerShell `truncated` → nothing; > 1 `v=spf1` value → `spf.multiple` only; > 512 UTF-8 bytes, or a `truncated` obs with note `"longer than 4096 characters"` → `spf.too_long` (`count` = bytes) only. `spf.void_lookups` only when `live=True` and more than 2 void targets. Thresholds: Plan decisions 7, 8, 10. Params: `all_*`/`ptr` `{domain}`; counts `{count}`; `include_*`/`redirect_ignored`/`include_loop` `{target}` (+ `{value}` for unverified); `syntax`/`wide_network`/`macros`/`after_all`/`no_all` `{value}` (no_all: the record).

- [ ] **Step 1: Write the failing name tests** (`test_names.py`)

```python
@pytest.mark.parametrize("raw,live,out", [
    (" @Shop.DEV. ", True, "shop.dev"), ("bücher.de", True, "xn--bcher-kva.de"),
    ("Bücher.example", False, "xn--bcher-kva.example"), ("example.com", False, "example.com"),
    ("shop.local", False, "shop.local"), ("mail.shop.dev", True, "mail.shop.dev"),
])
def test_idna(raw, live, out):
    assert normalise_domain(raw, live=live) == out


@pytest.mark.parametrize("raw,live,code", [
    ("example.com", True, "reserved_name"), ("shop.local", True, "reserved_name"),
    ("x.home.arpa", True, "reserved_name"), ("printer.lan", True, "reserved_name"),
    ("192.0.2.1", False, "ip_literal"), ("::1", True, "ip_literal"),
    ("localhost", False, "invalid_name"), ("a..dev", False, "invalid_name"), ("-a.dev", False, "invalid_name"),
    ("a.123", False, "invalid_name"), ("a" * 64 + ".dev", False, "invalid_name"),
    ("x." * 126 + "dev", False, "invalid_name"), ("user@shop.dev", False, "invalid_name"),
    ("shop.dev/x", False, "invalid_name"), ("_spf.shop.dev", False, "invalid_name"),
])
def test_refused_names(raw, live, code):
    with pytest.raises(NameRefused) as exc:
        normalise_domain(raw, live=live)
    assert exc.value.code == code and exc.value.message.startswith(exc.value.name + " ")


def test_targets_allow_one_service_label_but_never_private_names():
    assert normalise_target("_spf.Google.com.") == "_spf.google.com"
    with pytest.raises(NameRefused) as exc:
        normalise_target("internal.corp")
    assert exc.value.code == "reserved_name"


def test_owner_names_and_selectors():
    assert owner_name("shop.dev", "dkim", selector="s1") == "s1._domainkey.shop.dev"
    assert owner_name("shop.dev", "report", rua_domain="vendor.dev") == "shop.dev._report._dmarc.vendor.dev"
    assert [owner_name("shop.dev", p) for p in ("dmarc", "mta_sts", "tls_rpt", "bimi", "apex")] == [
        "_dmarc.shop.dev", "_mta-sts.shop.dev", "_smtp._tls.shop.dev", "default._bimi.shop.dev", "shop.dev"]
    assert valid_selector("selector1") and valid_selector("k1.mail") and not valid_selector("a_b")
    with pytest.raises(ValueError):
        owner_name("shop.dev", "dkim", selector="../x")


@pytest.mark.parametrize("name,org", [("a.b.example.co.uk", "example.co.uk"), ("mail.shop.dev", "shop.dev"),
    ("shop.dev", "shop.dev"), ("dept.x.gov.pk", "x.gov.pk"), ("m.shop.com.au", "shop.com.au")])
def test_registrable(name, org):
    assert registrable(name) == org
```

- [ ] **Step 2: Write the failing SPF tests** (`test_spf.py`; spec S1–S17 plus the loop cases)

```python
def spf(name, *values, state="found", source="pasted", note=None):
    return RecordObs("spf", name, state, source, tuple(values), note=note)


def run(domain, *recs, live=False):
    obs = Observations(recs)
    return sorted(i.rule for i in spf_issues(domain, obs, live=live)), spf_walk(domain, obs)


NET = [spf(f"_n{i}.google.com", "v=spf1 ip4:35.190.247.0/24 ~all") for i in (1, 2, 3)]
GOOGLE = spf("_spf.google.com", "v=spf1 include:_n1.google.com include:_n2.google.com include:_n3.google.com ~all")
ELEVEN = "v=spf1 " + " ".join(f"include:i{i}.mail.dev" for i in range(11)) + " -all"


@pytest.mark.parametrize("value,extra,rules,lookups", [
    ("v=spf1 +all", [], ["spf.all_pass"], "0"),                                                    # S1
    ("v=spf1 include:_spf.google.com ~all", [GOOGLE, *NET], ["spf.all_softfail"], "4"),            # S2
    ("v=spf1 include:_spf.google.com -all", [], ["spf.include_unverified"], "at least 1"),         # S3
    ("v=spf1 a mx ptr -all", [], ["spf.ptr"], "3"),                                                # S4
    (ELEVEN, [spf(f"i{i}.mail.dev", "v=spf1 -all") for i in range(11)], ["spf.too_many_lookups"], "11"),  # S5
    ("v=spf1 " + " ".join(f"a:h{i}.mail.dev" for i in range(9)) + " -all", [], ["spf.lookups_near_limit"], "9"),  # S6
    ("v=spf1 ip4:10.0.0.0/8 -all", [], ["spf.wide_network"], "0"),                                 # S7
    ("v=spf1 ip6:2001:db8::/16 -all", [], ["spf.wide_network"], "0"),                              # S8
    ("v=spf1 ip4:198.51.0.0/16 -all", [], [], "0"),
    ("v=spf1 include:a.test -all", [spf("a.test", "v=spf1 include:shop.dev -all")], ["spf.include_loop"], "2"),  # S10
    ("v=spf1 ip4:203.0.113.5 foo:bar -all", [], ["spf.syntax"], "0"),                              # S11
    ("v=spf1 mx", [], ["spf.no_all"], "1"),                                                        # S12
    ("v=spf1 -all redirect=_spf.example.net", [], ["spf.redirect_ignored"], "0"),                  # S13
    ("V=SPF1 IP4:192.0.2.1 -ALL", [], [], "0"),                                                    # S14
    ("v=spf1 exists:%{i}._spf.shop.dev -all", [], ["spf.macros"], "1"),                            # S17
    ("v=spf1 ?all", [], ["spf.all_neutral"], "0"),
    ("v=spf1 -all ip4:192.0.2.1", [], ["spf.after_all"], "0"),
    ("v=spf1 ip4:203.0.113.7/24 -all", [], [], "0"),                                               # host bits: note only
])
def test_vectors(value, extra, rules, lookups):
    got, walk = run("shop.dev", spf("shop.dev", value), *extra)
    assert got == rules and lookup_text(walk) == lookups


def test_multiple_states_and_non_spf_text():
    assert run("shop.dev", spf("shop.dev", "v=spf1 -all", "v=spf1 +all"))[0] == ["spf.multiple"]       # S9
    assert run("shop.dev", spf("shop.dev", state="missing", source="dig"))[0] == ["spf.missing"]
    assert run("shop.dev", spf("shop.dev", state="not_provided"))[0] == []
    assert run("shop.dev", spf("shop.dev", "v=spf1 inc", state="truncated", source="powershell"))[0] == []
    assert not is_spf("v=spf10 -all") and is_spf("v=spf1") and is_spf("V=SPF1 -all")                  # S15


def test_too_long():                                                                                # S16
    value = "v=spf1 " + " ".join(["ip4:192.0.2.1"] * 45) + " -all"
    issues = spf_issues("shop.dev", Observations([spf("shop.dev", value)]), live=False)
    assert [(i.rule, i.params["count"]) for i in issues] == [("spf.too_long", str(len(value)))]


def test_include_missing_and_void_lookups_live():
    targets = [spf(f"gone{i}.mail.dev", state="missing", source="live") for i in range(3)]
    value = "v=spf1 " + " ".join(f"include:gone{i}.mail.dev" for i in range(3)) + " -all"
    got, walk = run("shop.dev", spf("shop.dev", value, source="live"), *targets, live=True)
    assert got == ["spf.include_missing"] * 3 + ["spf.void_lookups"]
    assert walk.void == ("gone0.mail.dev", "gone1.mail.dev", "gone2.mail.dev")


def test_redirect_loop_is_a_loop_not_a_hang():
    got, walk = run("shop.dev", spf("shop.dev", "v=spf1 redirect=_spf.shop.dev"),
                    spf("_spf.shop.dev", "v=spf1 redirect=shop.dev"))
    assert got == ["spf.include_loop"] and walk.loops == ("shop.dev",) and walk.permerror


def test_a_chain_deeper_than_the_caps_stops_at_eleven_lookups():
    chain = [spf(f"c{i}.mail.dev", f"v=spf1 include:c{i + 1}.mail.dev -all") for i in range(12)]
    got, walk = run("shop.dev", spf("shop.dev", "v=spf1 include:c0.mail.dev -all"), *chain)
    assert got == ["spf.too_many_lookups"] and (walk.lookups, walk.exact) == (11, False)


def test_terms_notes_and_params():
    rec = parse_spf("v=spf1 ip4:10.0.0.0/8 ip4:203.0.113.7/24 include:%{d}.x.dev ~all")
    assert [t.kind for t in rec.terms] == ["ip4", "ip4", "include", "all"]
    assert rec.terms[1].note == "host bits set" and rec.macros == ("include:%{d}.x.dev",)
    issue = next(i for i in spf_issues("shop.dev", Observations([spf("shop.dev", rec.raw)]), live=False)
                 if i.rule == "spf.wide_network")
    assert issue.params["value"] == "ip4:10.0.0.0/8" and issue.terms == ("ip4:10.0.0.0/8",)
```

- [ ] **Step 3: Run the tests to verify they fail**

Run: `cd backend && uv run pytest tests/unit/email/test_names.py tests/unit/email/test_spf.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.email'`.

- [ ] **Step 4: Implement `model.py`, `names.py`, `spf.py`** per Interfaces. `normalise_domain`: strip whitespace, one leading `@`, one trailing dot; `ipaddress.ip_address` succeeds → `ip_literal`; any of `/`, `:`, `@`, whitespace → `invalid_name`; lower-case; `text.encode("idna").decode("ascii")` (`UnicodeError` → `invalid_name`); spec §5.8 step 2 length/label/TLD rules; with `live=True`, then `netpolicy.check_target("email", name)` (`reserved_name`/`ip_literal` kept, `invalid` → `invalid_name`). `spf_walk` is iterative (explicit path stack, no recursion) and counts as it goes.

- [ ] **Step 5: Run the tests, then the gates** — `cd backend && uv run pytest tests/unit/email -q` → PASS; gates clean.

- [ ] **Step 6: Commit** — `feat(email): record shapes, domain names and the SPF parser and evaluator`

### Task M6-B02: Fake DNS server on 127.0.0.1 (UDP + TCP) and its fixture

**Files:**
- Create: `backend/tests/fakes/dns_server.py`
- Test: `backend/tests/integration/test_email_fake_dns.py`

**Interfaces:**
- Consumes: the shared datagram-aware guard `tests/netguard.py` (R100: FakeDns sockets and the tests' clients run under it; a datagram to anything but loopback fails the test); `dnspython` (test code may use any of it: `dns.message.from_wire`, `make_response`, `dns.rrset.from_text_list`, `dns.query.udp/tcp`); `app.config.get_settings` (cache clear); `tests/conftest.py` `tmp_data_dir`.
- Produces (`tests/fakes/dns_server.py`):
  - `@dataclass(frozen=True) Seen(transport: str, name: str, rtype: str)` (`name` lower-case, no trailing dot; `rtype` `"TXT"`/`"MX"`/…).
  - Behaviours (frozen dataclasses, one module-level constructor each): `answer(*values)` — each value one RR; a value is a `str` (TXT, split into 255-byte character-strings when longer) or a `tuple[str, ...]` (one TXT RR with exactly those character-strings); for MX each value is `"<pref> <host>"`; `nxdomain()`, `nodata()`, `servfail()`, `refused()`, `drop()` (never answers), `truncate_then_tcp(*values)` (UDP reply has TC set and no answer; TCP gives the answer), `cname(target: str)` (CNAME at the name plus the target's own behaviour from the zone, both in the answer section), `wrong_id_then_answer(*values)` (first a reply with id+1, then the right one), `delay(seconds: float, then: Behaviour)`.
  - `class FakeDns(zone: Mapping[tuple[str, str], Behaviour] | None = None, *, default: Behaviour = nxdomain())`: binds UDP on `127.0.0.1:0`, then TCP on the same port (retries a fresh port up to 5 times); `.port`, `.address` (`"127.0.0.1:<port>"`), `.zone` (mutable dict; keys `(name, rtype)` lower-case), `.seen: list[Seen]` (in arrival order, thread-safe), `.on_query: Callable[[Seen, int], None] | None` (called with the 1-based packet number before answering), context manager; `__exit__` closes both sockets and joins the threads within 1 s (a pending `delay`/`drop` is released).
  - `closed_udp_port() -> int` — a `127.0.0.1` port that was bound and closed (nothing listens).
  - Fixture `fake_dns(tmp_data_dir, monkeypatch)` — yields a started `FakeDns` after `monkeypatch.setenv("VIBESCAN_DNS_RESOLVER_FOR_TESTS", fake.address)` and `get_settings.cache_clear()`; request it **before** `settings`/`app`/`client`. Test modules import it (`from tests.fakes.dns_server import fake_dns  # noqa: F401`).

- [ ] **Step 1: Write the failing tests** (`test_email_fake_dns.py`)

```python
def ask(fake, name, rtype="TXT", *, tcp=False, timeout=1.0):
    q = dns.message.make_query(name, rtype)
    send = dns.query.tcp if tcp else dns.query.udp
    return send(q, "127.0.0.1", timeout=timeout, port=fake.port)


def strings(resp):
    return [b"".join(rd.strings).decode() for rrset in resp.answer for rd in rrset if rrset.rdtype == 16]


def test_answers_txt_and_records_every_query():
    with FakeDns({("shop.dev", "TXT"): answer("v=spf1 -all", ("v=DMARC1; p=rej", "ect"))}) as fake:
        r = ask(fake, "Shop.Dev.")
    assert r.rcode() == dns.rcode.NOERROR and strings(r) == ["v=spf1 -all", "v=DMARC1; p=reject"]
    assert fake.seen == [Seen("udp", "shop.dev", "TXT")]


def test_long_txt_values_are_split_into_character_strings():
    with FakeDns({("k.shop.dev", "TXT"): answer("p=" + "A" * 400)}) as fake:
        rd = next(iter(ask(fake, "k.shop.dev").answer[0]))
    assert [len(s) for s in rd.strings] == [255, 147]


@pytest.mark.parametrize("behaviour,rcode,count", [
    (nxdomain(), dns.rcode.NXDOMAIN, 0), (nodata(), dns.rcode.NOERROR, 0),
    (servfail(), dns.rcode.SERVFAIL, 0), (refused(), dns.rcode.REFUSED, 0),
])
def test_negative_answers(behaviour, rcode, count):
    with FakeDns({("x.shop.dev", "TXT"): behaviour}) as fake:
        r = ask(fake, "x.shop.dev")
    assert r.rcode() == rcode and len(r.answer) == count


def test_unknown_names_default_to_nxdomain_and_mx_answers():
    with FakeDns({("shop.dev", "MX"): answer("10 mx1.shop.dev.")}) as fake:
        assert ask(fake, "nope.shop.dev").rcode() == dns.rcode.NXDOMAIN
        mx = next(iter(ask(fake, "shop.dev", "MX").answer[0]))
    assert (mx.preference, mx.exchange.to_text()) == (10, "mx1.shop.dev.")


def test_truncate_then_tcp():
    with FakeDns({("big.shop.dev", "TXT"): truncate_then_tcp("v=spf1 -all")}) as fake:
        udp = ask(fake, "big.shop.dev")
        tcp = ask(fake, "big.shop.dev", tcp=True)
    assert udp.flags & dns.flags.TC and not udp.answer and strings(tcp) == ["v=spf1 -all"]
    assert [s.transport for s in fake.seen] == ["udp", "tcp"]


def test_drop_and_delay():
    with FakeDns({("slow.shop.dev", "TXT"): drop(),
                  ("late.shop.dev", "TXT"): delay(0.3, answer("ok"))}) as fake:
        with pytest.raises(dns.exception.Timeout):
            ask(fake, "slow.shop.dev", timeout=0.2)
        t = time.monotonic()
        assert strings(ask(fake, "late.shop.dev")) == ["ok"] and time.monotonic() - t >= 0.29


def test_wrong_id_reply_is_ignored_by_a_careful_client():
    with FakeDns({("x.shop.dev", "TXT"): wrong_id_then_answer("v=spf1 -all")}) as fake:
        q = dns.message.make_query("x.shop.dev", "TXT")
        r = dns.query.udp(q, "127.0.0.1", timeout=1.0, port=fake.port, ignore_unexpected=True)
    assert strings(r) == ["v=spf1 -all"]


def test_cname_answers_carry_the_chain():
    zone = {("s1._domainkey.shop.dev", "TXT"): cname("s1.dkim.vendor.dev"),
            ("s1.dkim.vendor.dev", "TXT"): answer("v=DKIM1; p=")}
    with FakeDns(zone) as fake:
        r = ask(fake, "s1._domainkey.shop.dev")
    assert [rr.rdtype for rr in r.answer] == [dns.rdatatype.CNAME, dns.rdatatype.TXT]


def test_on_query_sees_the_packet_number_and_the_fixture_sets_the_env(fake_dns, settings):
    numbers = []
    fake_dns.on_query = lambda seen, n: numbers.append(n)
    ask(fake_dns, "a.shop.dev")
    ask(fake_dns, "b.shop.dev")
    assert numbers == [1, 2] and settings.dns_resolver_for_tests == fake_dns.address


def test_closed_port_has_no_listener():
    with pytest.raises(dns.exception.Timeout):
        q = dns.message.make_query("x.shop.dev", "TXT")
        dns.query.udp(q, "127.0.0.1", timeout=0.2, port=closed_udp_port())
```

(On Windows a send to a closed loopback port may raise `ConnectionResetError` instead of timing out; the last test accepts `(dns.exception.Timeout, ConnectionResetError)`.)

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest tests/integration/test_email_fake_dns.py -q` → FAIL (`ModuleNotFoundError: No module named 'tests.fakes.dns_server'`).

- [ ] **Step 3: Implement `tests/fakes/dns_server.py`** per Interfaces: one daemon thread per socket (`socket.settimeout(0.1)` loop until a stop `threading.Event`), TCP with 2-byte length framing, responses from `dns.message.make_response(query)` with rrsets from `dns.rrset.from_text_list` (TXT rdata text built with `"` quoting and `\"`/`\\` escaping). `drop`/`delay` wait on the stop event so exit is prompt; `delay` answers from a short-lived thread so other queries are not blocked.

- [ ] **Step 4: Run the tests, then the gates** — PASS; gates clean.

- [ ] **Step 5: Commit** — `test(email): fake UDP and TCP DNS server on loopback with scripted behaviours`

### Task M6-B03: DMARC and DKIM (stdlib DER reader, key-size thresholds)

**Files:**
- Create: `backend/app/email/dmarc.py`, `backend/app/email/dkim.py`, `backend/tests/fixtures/email/keys.json`
- Test: `backend/tests/unit/email/test_dmarc.py`, `backend/tests/unit/email/test_dkim.py`

**Interfaces:**
- Consumes: M6-B01 `RecordObs`, `Issue`, `Observations`, `registrable`, `is_under`.
- Produces (`dmarc.py`): `@dataclass(frozen=True) DmarcRecord(raw, tags: Mapping[str, str], errors: tuple[str, ...], unknown: tuple[str, ...], rua: tuple[str, ...], ruf: tuple[str, ...], version_exact: bool)`; `looks_like_dmarc(value) -> bool` (some tag `v` equals `DMARC1`, case-insensitive, at any position — so D4 is a malformed DMARC record, not "no record"); `parse_dmarc(value) -> DmarcRecord`; `@dataclass(frozen=True) DmarcPolicy(p: str, sp: str | None, pct: int, inherited_from: str | None)` with `enforced -> bool` (`p` or inherited `sp`/`p` in quarantine/reject and `pct == 100`); `dmarc_issues(domain: str, obs: Observations, *, live: bool) -> tuple[list[Issue], DmarcPolicy | None]`; `rua_domains(record) -> list[str]` (domains of `mailto:` rua addresses, de-duplicated; live uses it for the `_report._dmarc` names).
- Produces (`dkim.py`): `DER_MAX = 4096`; `rsa_bits(der: bytes) -> int | None`; `@dataclass(frozen=True) DkimKey(raw, tags: Mapping[str, str], errors: tuple[str, ...], key_type: str, bits: int | None, revoked: bool, testing: bool, sha1_only: bool)`; `parse_dkim(value) -> DkimKey`; `usable(key) -> bool` (no errors, not revoked, RSA ≥ 1024 bits or ed25519); `dkim_issues(domain: str, obs: Observations, *, live: bool, selectors_tried: int) -> list[Issue]`.

DMARC rules (spec §5.3): `errors` (→ `dmarc.malformed`, `value` = errors joined by `"; "`) for `v` missing or not first, a duplicate tag, `p` missing, a `p`/`sp`/`np` value not in none|quarantine|reject, `pct` not an integer 0..100, an `rua`/`ruf` entry not starting `mailto:`. `adkim`/`aspf` outside `r|s` are **not** errors: `dmarc.alignment_invalid` (`value` e.g. `"adkim=x"`). Otherwise, in order: `p=none` → `p_none`; `p=quarantine` → `p_quarantine`; `sp=none` with `p != none` → `sp_none`; `pct < 100` → `pct_partial` (`count`); no rua → `no_rua`. Two or more values with `looks_like_dmarc` → `dmarc.multiple` (`count`) only. Name `_dmarc.<domain>` `missing` (evidence) → look at `_dmarc.<registrable(domain)>` when it differs: found and valid → `dmarc.inherited` (`target` = org, `policy` = `"p=<sp or p>"`) plus `p_none`/`pct_partial` evaluated on that effective policy, nothing else; org `missing` → `dmarc.missing`; org not available → no issue (Plan decision 12). Org equal to domain and missing → `dmarc.missing`. Live only: for each rua domain not equal to the domain and not under its org domain, obs `dmarc` at `<domain>._report._dmarc.<rua-domain>` with state `missing`, or found without a `v=DMARC1` value → `dmarc.rua_unauthorised` (`target` = rua domain); no obs → nothing.

DKIM rules (spec §5.4): `p=` whitespace (spaces, tabs, CR, LF) removed before `base64.b64decode(..., validate=True)`; empty `p=` → revoked; decode error, a DER that `rsa_bits` rejects, `v` present but not first or not `DKIM1`, an ed25519 key not exactly 32 bytes → `errors` (`dkim.malformed`, `value` = `"the key could not be read"` or the specific error); `t=` flag `y` → `dkim.testing`; `h=` without `sha256` → `dkim.sha1_only`; bits < 1024 → `dkim.key_weak` (`bits`); 1024 ≤ bits < 2048 → `dkim.key_1024` (`bits`). Revoked: `dkim.revoked` when no other found selector of the domain is `usable`, else `dkim.revoked_rotated`. Live with `selectors_tried > 0` and no found DKIM obs → `dkim.none_found` (`count` = selectors_tried). Pasted without DKIM obs → nothing. Issue `name` = `<sel>._domainkey.<domain>` (or `"(unnamed selector)"` for `selector=None`), `selector` set.

`rsa_bits`: tag + length (short form, or long form of 1..4 bytes), every length checked against the remaining buffer, nesting depth ≤ 4, input ≤ `DER_MAX`; accepts SPKI with OID `1.2.840.113549.1.1.1` (DER `06 09 2A 86 48 86 F7 0D 01 01 01`), optional NULL, a BIT STRING with 0 unused bits wrapping `SEQUENCE{INTEGER n, INTEGER e}`, or that bare PKCS#1 sequence; bits = `int.from_bytes(n_bytes.lstrip(b"\0")).bit_length()`; anything else → `None`, never an exception.

- [ ] **Step 1: Generate the key fixture once** (dev Mac; LibreSSL/OpenSSL both work)

```bash
cd backend/tests/fixtures/email && for b in 512 1024 2048 4096; do openssl genrsa -out /tmp/k$b.pem $b 2>/dev/null; done
python3 - <<'PY'
import base64, json, subprocess
def der(*args): return base64.b64encode(subprocess.run(["openssl", "rsa", *args, "-outform", "DER"], capture_output=True, check=True).stdout).decode()
keys = {f"rsa{b}_spki": der("-in", f"/tmp/k{b}.pem", "-pubout") for b in (512, 1024, 2048, 4096)}
keys["rsa2048_pkcs1"] = der("-in", "/tmp/k2048.pem", "-RSAPublicKey_out")
keys["ed25519_raw"] = base64.b64encode(bytes(range(32))).decode()
keys["generated_by"] = "openssl genrsa <bits>; openssl rsa -pubout|-RSAPublicKey_out -outform DER | base64 (M6-B03)"
open("keys.json", "w").write(json.dumps(keys, indent=2) + "\n")
PY
rm -f /tmp/k*.pem
```
Expected: `keys.json` with 7 keys. Tests never generate keys.

- [ ] **Step 2: Write the failing DMARC tests** (`test_dmarc.py`; D1–D12)

```python
def dm(name, *values, state="found", source="pasted"):
    return RecordObs("dmarc", name, state, source, tuple(values))


def rules(domain, *recs, live=False):
    issues, _ = dmarc_issues(domain, Observations(recs), live=live)
    return sorted(i.rule for i in issues)


D = "_dmarc.shop.dev"


@pytest.mark.parametrize("values,expected", [
    ((), ["dmarc.missing"]),                                                                          # D1 (dig NXDOMAIN)
    (("v=DMARC1; p=none; rua=mailto:d@shop.dev",), ["dmarc.p_none"]),                                 # D2
    (("v=DMARC1; p=reject",), ["dmarc.no_rua"]),                                                      # D3
    (("p=reject; v=DMARC1",), ["dmarc.malformed"]),                                                   # D4
    (("v=DMARC1; p=reject; p=none",), ["dmarc.malformed"]),                                           # D5
    (("v=DMARC1; p=quarantine; pct=25; rua=mailto:d@shop.dev",), ["dmarc.p_quarantine", "dmarc.pct_partial"]),  # D6
    (("v=DMARC1; p=reject; sp=none; rua=mailto:d@shop.dev",), ["dmarc.sp_none"]),                     # D7
    (("v=DMARC1; p=reject; adkim=x; rua=mailto:d@shop.dev",), ["dmarc.alignment_invalid"]),           # D8
    (("v=DMARC1; p=reject", "v=DMARC1; p=none"), ["dmarc.multiple"]),                                 # D9
    (("v=DMARC1; p=reject; rua=https://x",), ["dmarc.malformed"]),                                    # D11
    (("v=dmarc1; p=reject; rua=mailto:d@shop.dev",), []),
    ((" v = DMARC1 ;p=reject ; rua=mailto:d@shop.dev ;",), []),
])
def test_vectors(values, expected):
    rec = dm(D, *values, state="found" if values else "missing", source="pasted" if values else "dig")
    assert rules("shop.dev", rec) == expected


def test_external_reports_need_authorisation_live():                                                  # D10
    rec = dm(D, "v=DMARC1; p=reject; rua=mailto:x@vendor.dev,mailto:me@shop.dev", source="live")
    auth = dm("shop.dev._report._dmarc.vendor.dev", state="missing", source="live")
    assert rules("shop.dev", rec, auth, live=True) == ["dmarc.rua_unauthorised"]
    assert rules("shop.dev", rec, live=True) == [] and rules("shop.dev", rec, auth) == []


def test_subdomain_inherits_the_parent_policy():                                                      # D12
    sub, parent = dm("_dmarc.mail.shop.dev", state="missing", source="dig"), dm(D, "v=DMARC1; p=reject")
    issues, policy = dmarc_issues("mail.shop.dev", Observations([sub, parent]), live=False)
    assert [(i.rule, i.params["target"], i.params["policy"]) for i in issues] == [("dmarc.inherited", "shop.dev", "p=reject")]
    assert policy == DmarcPolicy("reject", None, 100, "shop.dev") and policy.enforced
    assert dmarc_issues("mail.shop.dev", Observations([sub]), live=False) == ([], None)
    assert rules("mail.shop.dev", sub, dm(D, state="missing", source="dig")) == ["dmarc.missing"]
```

- [ ] **Step 3: Write the failing DKIM tests** (`test_dkim.py`; K1–K12)

```python
KEYS = json.loads((Path(__file__).parents[2] / "fixtures" / "email" / "keys.json").read_text("utf-8"))


def dk(sel, value=None, state="found", source="pasted"):
    return RecordObs("dkim", f"{sel}._domainkey.shop.dev", state, source, (value,) if value else (), selector=sel)


def rules(*recs, live=False, tried=0):
    return sorted(i.rule for i in dkim_issues("shop.dev", Observations(recs), live=live, selectors_tried=tried))


@pytest.mark.parametrize("value,expected", [
    (f"v=DKIM1; k=rsa; p={KEYS['rsa512_spki']}", ["dkim.key_weak"]),                     # K1
    (f"v=DKIM1; k=rsa; p={KEYS['rsa1024_spki']}", ["dkim.key_1024"]),                    # K2
    (f"v=DKIM1; k=rsa; p={KEYS['rsa2048_spki']}", []),                                   # K3
    (f"v=DKIM1; p={KEYS['rsa2048_pkcs1']}", []),                                         # K4
    (f"v=DKIM1; k=ed25519; p={KEYS['ed25519_raw']}", []),                                # K5
    ("v=DKIM1; p=", ["dkim.revoked"]),                                                   # K6
    (f"v=DKIM1; t=y; p={KEYS['rsa2048_spki']}", ["dkim.testing"]),                       # K8
    ("v=DKIM1; p=!!!", ["dkim.malformed"]),                                              # K9
    (f"v=DKIM1; h=sha1; p={KEYS['rsa2048_spki']}", ["dkim.sha1_only"]),                  # K10
    (f"k=rsa; p={KEYS['rsa4096_spki']}", []),
    ("v=DKIM1; k=ed25519; p=" + base64.b64encode(b"x" * 31).decode(), ["dkim.malformed"]),
])
def test_vectors(value, expected):
    assert rules(dk("s1", value)) == expected


def test_bits_param_and_rotation():                                                      # K1, K7
    weak = dkim_issues("shop.dev", Observations([dk("s1", f"p={KEYS['rsa512_spki']}")]), live=False, selectors_tried=0)
    assert weak[0].params["bits"] == "512" and weak[0].selector == "s1"
    assert rules(dk("s1", "v=DKIM1; p="), dk("s2", f"p={KEYS['rsa2048_spki']}")) == ["dkim.revoked_rotated"]


def test_whitespace_folded_key_is_read():
    key = KEYS["rsa2048_spki"]
    assert rules(dk("s1", f"v=DKIM1; k=rsa; p={key[:60]} {key[60:120]}\n\t{key[120:]}")) == []


def test_der_reader_never_raises():                                                      # K11
    spki = base64.b64decode(KEYS["rsa2048_spki"])
    assert rsa_bits(spki) == 2048 and rsa_bits(base64.b64decode(KEYS["rsa2048_pkcs1"])) == 2048
    for bad in (spki[:40], b"\x30\x84\xff\xff\xff\xff", b"\x30\x82\x01\x22" + b"\x00" * 3, b"", b"\x02\x01", b"\x30" * 5000):
        assert rsa_bits(bad) is None
    assert rules(dk("s1", "p=" + base64.b64encode(b"\x30\x82\x7f\xff\x02").decode())) == ["dkim.malformed"]


def test_none_found_only_after_live_guessing():                                          # K12
    misses = [dk(s, state="missing", source="live") for s in ("s1", "google")]
    assert rules(*misses, live=True, tried=21) == ["dkim.none_found"]
    assert rules(live=False) == [] and rules(*misses, live=True, tried=0) == []
```

- [ ] **Step 4: Run to verify they fail** — `cd backend && uv run pytest tests/unit/email/test_dmarc.py tests/unit/email/test_dkim.py -q` → FAIL (`ModuleNotFoundError: No module named 'app.email.dmarc'`).
- [ ] **Step 5: Implement `dmarc.py` and `dkim.py`** per Interfaces (one shared `_tag_list(value) -> tuple[list[tuple[str, str]], list[str]]` in `dmarc.py`, imported by `dkim.py`; ≤ 64 tags).
- [ ] **Step 6: Run the tests, then the gates** — PASS; gates clean.
- [ ] **Step 7: Commit** — `feat(email): DMARC and DKIM checks with a stdlib DER key-size reader`

### Task M6-B04: MX, MTA-STS, TLS-RPT, BIMI and the pasted header block

**Files:**
- Create: `backend/app/email/mx.py`, `backend/app/email/mtasts.py`, `backend/app/email/tlsrpt.py`, `backend/app/email/bimi.py`, `backend/app/email/headers.py`
- Test: `backend/tests/unit/email/test_mx_misc.py`, `backend/tests/unit/email/test_headers.py`

**Interfaces:**
- Consumes: M6-B01 `RecordObs`, `Issue`, `Observations`, `registrable`, `is_under`, `clean_text`.
- Produces:
  - `mx.py`: `@dataclass(frozen=True) MxEntry(pref: int, host: str)`; `parse_mx(value) -> MxEntry | None` (`"<0..65535> <host>"`, host lower-case without trailing dot, `"."` kept for null MX); `has_mx(obs, domain) -> bool | None` (found with ≥ 1 non-null entry → True; `missing` → False; else None); `mx_issues(domain, obs) -> list[Issue]`: exactly one entry `0 .` → `mx.null`, and when the apex SPF value is not exactly `v=spf1 -all` (case-insensitive, whitespace-normalised) also `mx.null_spf_open` (`value` = the SPF value, or `"no SPF record"` when none is found); `missing` with `source == "live"` → `mx.missing`.
  - `mtasts.py`: `@dataclass(frozen=True) StsTxt(errors, id)`; `parse_sts_txt(value) -> StsTxt` (`v=STSv1` first, `id` 1..32 alphanumerics required); `@dataclass(frozen=True) StsPolicy(errors, mode, mx: tuple[str, ...], max_age: int | None)`; `parse_sts_policy(text) -> StsPolicy` (lines `key: value`; `version: STSv1`, `mode` ∈ enforce|testing|none, ≥ 1 `mx:` with an optional `*.` first label, `max_age` integer 0..31557600); `mta_sts_issues(domain, obs, *, has_mx: bool | None) -> list[Issue]`: TXT at `_mta-sts.<d>` with errors → `mta_sts.malformed`; `missing` and `has_mx is True` → `mta_sts.missing`; policy obs (type `mta_sts_policy`, name `mta-sts.<d>`) errors → `mta_sts.policy_malformed`, `mode: testing` → `mta_sts.testing`, `mode: none` → `mta_sts.disabled`.
  - `tlsrpt.py`: `parse_tlsrpt(value) -> tuple[str, ...]` (errors: `v=TLSRPTv1` first; `rua=` required, comma-separated `mailto:`/`https:`); `tls_rpt_issues(domain, obs, *, has_mta_sts: bool) -> list[Issue]`: errors → `tls_rpt.malformed`; `missing` and `has_mta_sts` → `tls_rpt.missing`.
  - `bimi.py`: `parse_bimi(value) -> tuple[str, ...]` (errors: `v=BIMI1` first; `l=`/`a=` empty or `https://`); `bimi_issues(domain, obs, *, dmarc_enforced: bool | None) -> list[Issue]` (`None` = DMARC unknown; the caller passes `DmarcPolicy.enforced`, or `False` when DMARC is known to be missing): errors → `bimi.malformed`; found and `dmarc_enforced is False` → `bimi.without_enforcement`.
  - `headers.py`: `@dataclass(frozen=True) DkimSig(d: str, s: str, a: str)`; `@dataclass(frozen=True) AuthResult(method: str, result: str, props: Mapping[str, str])`; `@dataclass(frozen=True) HeaderFacts(from_domain: str | None, return_path_domain: str | None, dkim: tuple[DkimSig, ...], results: tuple[AuthResult, ...])`; `HEADER_NAMES = ("Authentication-Results", "ARC-Authentication-Results", "Received-SPF", "DKIM-Signature", "From", "Return-Path", "Sender")`; `parse_headers(text: str) -> HeaderFacts` (unfolds continuation lines, reads the first 5 `DKIM-Signature` and 10 `(ARC-)Authentication-Results`, each value capped at 2048 chars after unfolding; other headers skipped); `header_selectors(facts, domain) -> list[str]` (`s` of each signature whose `d` is or is under `domain`, valid selectors only, order kept, de-duplicated); `header_issues(domain, facts) -> list[Issue]`: a signature with `a=rsa-sha1` whose `d` is (under) the domain → `header.dkim_sha1` (`domain` = `d`); a `fail|softfail|permerror|temperror` result whose `header.from`, `header.d`, `header.i` or `smtp.mailfrom` is (under) the domain → `header.auth_failed` (`method`, `result`); `from_domain` under the domain and neither any DKIM `d` nor the Return-Path domain has the same `registrable` → `header.not_aligned` (`value` = the DKIM `d`s and the Return-Path domain joined by `", "`). Header issues use `record="dkim"` for `dkim_sha1`, else `"dmarc"`, `name = f"message:{domain}"`, `source="header"`.

- [ ] **Step 1: Write the failing tests** (`test_mx_misc.py`: M1–M6; `test_headers.py`: H1–H4)

```python
def obs(*recs):
    return Observations(recs)


def r(type_, name, *values, state="found", source="pasted"):
    return RecordObs(type_, name, state, source, tuple(values))


def test_null_mx():                                                                        # M1, M2
    null = r("mx", "shop.dev", "0 .")
    assert [i.rule for i in mx_issues("shop.dev", obs(null, r("spf", "shop.dev", "v=spf1 -all")))] == ["mx.null"]
    got = mx_issues("shop.dev", obs(null, r("spf", "shop.dev", "v=spf1 include:x.dev -all")))
    assert [(i.rule, i.params.get("value")) for i in got] == [("mx.null", None), ("mx.null_spf_open", "v=spf1 include:x.dev -all")]
    assert [i.rule for i in mx_issues("shop.dev", obs(r("mx", "shop.dev", state="missing", source="live")))] == ["mx.missing"]
    assert mx_issues("shop.dev", obs(r("mx", "shop.dev", state="missing", source="dig"))) == []
    assert parse_mx("10 MX1.Shop.Dev.") == MxEntry(10, "mx1.shop.dev") and parse_mx("70000 x.dev") is None


def test_mta_sts():                                                                        # M3, M4
    assert [i.rule for i in mta_sts_issues("shop.dev", obs(r("mta_sts", "_mta-sts.shop.dev", "v=STSv1;")), has_mx=True)] == ["mta_sts.malformed"]
    policy = "version: STSv1\nmode: testing\nmx: mx.shop.dev\nmax_age: 86400"
    assert [i.rule for i in mta_sts_issues("shop.dev", obs(r("mta_sts_policy", "mta-sts.shop.dev", policy)), has_mx=True)] == ["mta_sts.testing"]
    assert [i.rule for i in mta_sts_issues("shop.dev", obs(r("mta_sts_policy", "mta-sts.shop.dev", policy.replace("testing", "none"))), has_mx=True)] == ["mta_sts.disabled"]
    assert parse_sts_policy("version: STSv1\nmode: enforce\nmax_age: 99999999").errors  # no mx, max_age too big
    missing = r("mta_sts", "_mta-sts.shop.dev", state="missing", source="live")
    assert [i.rule for i in mta_sts_issues("shop.dev", obs(missing), has_mx=True)] == ["mta_sts.missing"]
    assert mta_sts_issues("shop.dev", obs(missing), has_mx=None) == []
    assert parse_sts_txt("v=STSv1; id=20261104").errors == ()


def test_tls_rpt_and_bimi():                                                               # M5, M6
    assert [i.rule for i in tls_rpt_issues("shop.dev", obs(r("tls_rpt", "_smtp._tls.shop.dev", "v=TLSRPTv1; rua=ftp://x")), has_mta_sts=True)] == ["tls_rpt.malformed"]
    gone = r("tls_rpt", "_smtp._tls.shop.dev", state="missing", source="live")
    assert [i.rule for i in tls_rpt_issues("shop.dev", obs(gone), has_mta_sts=True)] == ["tls_rpt.missing"]
    bimi = r("bimi", "default._bimi.shop.dev", "v=BIMI1; l=https://shop.dev/logo.svg")
    assert [i.rule for i in bimi_issues("shop.dev", obs(bimi), dmarc_enforced=False)] == ["bimi.without_enforcement"]
    assert bimi_issues("shop.dev", obs(bimi), dmarc_enforced=True) == []
    assert bimi_issues("shop.dev", obs(bimi), dmarc_enforced=None) == []
    assert [i.rule for i in bimi_issues("shop.dev", obs(r("bimi", "default._bimi.shop.dev", "v=BIMI1; l=http://x")), dmarc_enforced=None)] == ["bimi.malformed"]
```

```python
SIG = "DKIM-Signature: v=1; a=rsa-sha256; d=shop.dev; s=google;\n\th=from:subject; bh=abc=; b=xyz"


def test_selector_from_a_signature():                                                       # H1
    facts = parse_headers(SIG + "\nFrom: Shop <orders@shop.dev>")
    assert header_selectors(facts, "shop.dev") == ["google"] and header_issues("shop.dev", facts) == []


def test_failed_dmarc_result():                                                             # H2
    facts = parse_headers("Authentication-Results: mx.google.com;\n       dmarc=fail (p=NONE) header.from=shop.dev")
    assert [(i.rule, i.params["method"], i.params["result"]) for i in header_issues("shop.dev", facts)] == [
        ("header.auth_failed", "dmarc", "fail")]


def test_not_aligned():                                                                     # H3
    text = ("From: a@shop.dev\nReturn-Path: <b@bounces.sendgrid.net>\n"
            "DKIM-Signature: v=1; a=rsa-sha256; d=sendgrid.net; s=smtpapi; b=x")
    [issue] = header_issues("shop.dev", parse_headers(text))
    assert (issue.rule, issue.params["value"], issue.name) == ("header.not_aligned", "sendgrid.net, bounces.sendgrid.net", "message:shop.dev")


def test_sha1_signature_and_caps():                                                         # H4
    facts = parse_headers("From: a@shop.dev\nDKIM-Signature: v=1; a=rsa-sha1; d=shop.dev; s=old; b=x")
    assert [i.rule for i in header_issues("shop.dev", facts)] == ["header.dkim_sha1"]
    many = "\n".join(f"DKIM-Signature: v=1; a=rsa-sha256; d=shop.dev; s=s{i}; b=x" for i in range(9))
    assert len(parse_headers(many).dkim) == 5
    assert len(parse_headers("Authentication-Results: x; spf=pass " + "y" * 5000).results[0].props.get("raw", "")) <= 2048
```

(`AuthResult.props` keeps the parsed `header.*`/`smtp.*` properties plus `"raw"`, the method's clause text capped at 2048 chars.)

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest tests/unit/email/test_mx_misc.py tests/unit/email/test_headers.py -q` → FAIL (`ModuleNotFoundError`).
- [ ] **Step 3: Implement the five modules** per Interfaces (each ≤ 64 tags/lines evaluated).
- [ ] **Step 4: Run the tests, then the gates** — PASS; gates clean.
- [ ] **Step 5: Commit** — `feat(email): MX, MTA-STS, TLS-RPT, BIMI and header-block checks`

### Task M6-B05: Pasted input reader (dig, Windows nslookup, Resolve-DnsName, zone, bare values, headers)

**Files:**
- Create: `backend/app/email/paste.py`, `backend/tests/fixtures/email/paste/{dig_answer,dig_negative,nslookup_windows,nslookup_nxdomain,resolve_dnsname_table,zone_multiline,bare_values,headers_gmail,mixed_two_domains,garbage}.txt`
- Test: `backend/tests/unit/email/test_paste.py`

**Interfaces:**
- Consumes: M6-B01 `RecordObs`, `RecordType`, `MAX_*`, `is_under`, `valid_selector`, `spf.is_spf`, `spf.parse_spf`, `spf.include_targets`; M6-B03 `dmarc.looks_like_dmarc`; M6-B04 `headers.parse_headers`, `HeaderFacts`, `HEADER_NAMES`.
- Produces: `@dataclass(frozen=True) PasteResult(records: tuple[RecordObs, ...], headers: HeaderFacts | None, unattributed: tuple[str, ...], unrecognised_lines: int, warnings: tuple[str, ...])`; `parse_paste(text: str, domains: Sequence[str], *, declared_absent: Mapping[str, Sequence[RecordType]] | None = None) -> PasteResult`; `found_types(result, domain) -> set[RecordType]`; `decode_txt(rdata: str) -> str` (the `"…"` character-strings of one RR joined with no separator, decoding `\"`, `\\` and `\DDD`).

Behaviour (spec §5.1, binding): text normalised (`\r\n`/`\r` → `\n`, BOM and NULs removed); only the first `MAX_LINES` lines are read (warning `"Only the first 500 lines were read"`) and the first `MAX_RECORDS` records kept (warning `"Only the first 50 records were used"`); recognisers in spec order (dig answer/zone, dig header+question, Windows nslookup, Resolve-DnsName table, header block, bare value); a value longer than `MAX_VALUE_CHARS` → state `truncated`, note `"longer than 4096 characters"`. One `RecordObs` per `(type, name, selector)`: several RRs at one name become several `values` (so two SPF RRs give `spf.multiple`). Type from owner name and value: apex TXT `is_spf` → `spf`; `_dmarc.<d>` with `looks_like_dmarc` → `dmarc`; `<sel>._domainkey.<d>` → `dkim` (selector); `_mta-sts.<d>` → `mta_sts`; `_smtp._tls.<d>` → `tls_rpt`; `<sel>._bimi.<d>` → `bimi`; apex MX → `mx` (`"<pref> <host>"`); a `version: STSv1` policy block → `mta_sts_policy` at `mta-sts.<d>`. TXT values without the expected tag are ignored for that type. A name outside every scan domain is kept only when it is an `include_targets` entry of a kept SPF record (transitively); otherwise its name goes to `unattributed`. Bare values without an owner: one scan domain → that domain (DKIM `selector=None`); two or more → `unattributed` (the API answers `paste_unattributed`). `source` per recogniser: `dig`, `nslookup`, `powershell`, `pasted` (bare/zone), `header`. dig `NXDOMAIN` or `NOERROR` + `ANSWER: 0` → `missing`; `SERVFAIL`/`REFUSED` → `lookup_failed`; nslookup "Non-existent domain"/"No answer"/"No … records available" → `missing`. A Resolve-DnsName row ending `...}` or `…}` → `truncated`, note `"cut off by PowerShell"`, warning `"Run Resolve-DnsName <name> -Type TXT | Select-Object -ExpandProperty Strings"`. nslookup output with only addresses → warning `"Run nslookup -type=txt <name>"`. `declared_absent[d]` types with no record of that type for `d` → `RecordObs(type, owner, "missing", "declared_absent")` (owner via `owner_name`; DKIM is not declarable); when one was pasted anyway, the pasted record wins and a warning says `"You said there is no <TYPE> record for <d>, but one was pasted"`. Unrecognised non-blank lines are counted. Bare-value continuation lines are joined with one space.

Fixture files (exact; `nslookup_windows.txt` is written and committed with CRLF line ends, as Windows prints them — the test asserts its raw bytes contain `b"\r\n"`; no `.gitattributes` change):

`dig_answer.txt`
```
; <<>> DiG 9.18.24 <<>> TXT shop.dev
;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4242
;; flags: qr rd ra; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1

;; QUESTION SECTION:
;shop.dev.			IN	TXT

;; ANSWER SECTION:
shop.dev.		300	IN	TXT	"v=spf1 include:_spf.google.com " "~all"
shop.dev.		300	IN	TXT	"google-site-verification=abc123"
_dmarc.shop.dev.	300	IN	TXT	"v=DMARC1; p=rej" "ect; rua=mailto:d@shop.dev"
_spf.google.com.	300	IN	TXT	"v=spf1 ip4:35.190.247.0/24 ~all"
shop.dev.		300	IN	MX	10 mx1.shop.dev.
```

`dig_negative.txt` — three dig blocks: `status: NXDOMAIN` for `;_dmarc.shop.dev. IN TXT`; `status: NOERROR` with `ANSWER: 0` for `;s1._domainkey.shop.dev. IN TXT`; `status: SERVFAIL` for `;shop.dev. IN MX` (each block: the `->>HEADER<<-` line, the `;; flags:` line, a blank line, `;; QUESTION SECTION:`, the question line).

`nslookup_windows.txt` (CRLF)
```
Server:  router.lan
Address:  192.168.1.1

Non-authoritative answer:
shop.dev        text =

        "v=spf1 include:_spf.google.com ~all"
shop.dev        text =

        "google-site-verification=abc123"
_dmarc.shop.dev text =

        "v=DMARC1; p=rej"
        "ect; rua=mailto:d@shop.dev"
google._domainkey.shop.dev      text =

        "v=DKIM1; k=rsa; p=MIIBIjANBgkq"
        "hkiG9w0BAQEFAAOCAQ8A"
```

`nslookup_nxdomain.txt`
```
Server:  router.lan
Address:  192.168.1.1

*** router.lan can't find _dmarc.shop.dev: Non-existent domain
*** No mail exchanger (MX) records available for shop.dev
```

`resolve_dnsname_table.txt`
```
Name                          Type   TTL   Section    Strings
----                          ----   ---   -------    -------
shop.dev                      TXT    300   Answer     {v=spf1 include:_spf.google.com ~all}
_dmarc.shop.dev               TXT    300   Answer     {v=DMARC1; p=quarantine; rua=mailto:d@shop.dev}
s1._domainkey.shop.dev        TXT    300   Answer     {v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOC...}
```

`zone_multiline.txt`
```
s1._domainkey.shop.dev. 3600 IN TXT ( "v=DKIM1; k=rsa; "
        "p=AAAA"
        "BBBB" )
```

`bare_values.txt`
```
v=spf1 include:mailgun.org ~all

"v=DMARC1; p=none"

v=DKIM1; k=rsa;
p=MIGfMA0GCSqG
SIb3DQEBAQUAA4GN
```

`headers_gmail.txt`
```
Delivered-To: me@gmail.com
Return-Path: <bounce@bounces.sendgrid.net>
Authentication-Results: mx.google.com;
       dkim=pass header.i=@sendgrid.net header.s=smtpapi header.b=abc;
       spf=pass smtp.mailfrom=bounces.sendgrid.net;
       dmarc=fail (p=NONE sp=NONE dis=NONE) header.from=shop.dev
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=sendgrid.net;
	h=from:subject; s=smtpapi; bh=abc=; b=xyz
DKIM-Signature: v=1; a=rsa-sha256; d=shop.dev; s=s1; h=from; bh=a=; b=b
From: Shop <orders@shop.dev>
Subject: Your order
```

`mixed_two_domains.txt`
```
shop.dev.          300 IN TXT "v=spf1 -all"
_dmarc.other.dev.  300 IN TXT "v=DMARC1; p=reject"
unrelated.dev.     300 IN TXT "v=spf1 -all"
```

`garbage.txt` — five lines of prose (`Hello, this is not DNS.` … ) and one `<html>` line.

- [ ] **Step 1: Write the fixtures above, then the failing tests** (`test_paste.py`)

```python
PASTE = Path(__file__).parents[2] / "fixtures" / "email" / "paste"


def rows(result):
    return [(r.type, r.name, r.state, r.source, r.values, r.selector) for r in result.records]


def load(name, domains=("shop.dev",), **kw):
    return parse_paste((PASTE / name).read_bytes().decode("utf-8"), list(domains), **kw)


def test_dig_answer():
    assert rows(load("dig_answer.txt")) == [
        ("spf", "shop.dev", "found", "dig", ("v=spf1 include:_spf.google.com ~all",), None),
        ("dmarc", "_dmarc.shop.dev", "found", "dig", ("v=DMARC1; p=reject; rua=mailto:d@shop.dev",), None),
        ("spf", "_spf.google.com", "found", "dig", ("v=spf1 ip4:35.190.247.0/24 ~all",), None),
        ("mx", "shop.dev", "found", "dig", ("10 mx1.shop.dev",), None),
    ]


def test_dmarc_split_across_strings_joins_without_separator():
    for name in ("dig_answer.txt", "nslookup_windows.txt"):
        res = load(name)
        [dmarc] = [r for r in res.records if r.type == "dmarc"]
        assert dmarc.values == ("v=DMARC1; p=reject; rua=mailto:d@shop.dev",)
        issues, _ = dmarc_issues("shop.dev", Observations(res.records), live=False)
        assert "dmarc.malformed" not in {i.rule for i in issues}


def test_dig_negative_answers_are_evidence():
    assert [(t, n, s, src) for t, n, s, src, _, _ in rows(load("dig_negative.txt"))] == [
        ("dmarc", "_dmarc.shop.dev", "missing", "dig"), ("dkim", "s1._domainkey.shop.dev", "missing", "dig"),
        ("mx", "shop.dev", "lookup_failed", "dig")]


def test_windows_nslookup_crlf():
    assert b"\r\n" in (PASTE / "nslookup_windows.txt").read_bytes()
    got = rows(load("nslookup_windows.txt"))
    assert got[0] == ("spf", "shop.dev", "found", "nslookup", ("v=spf1 include:_spf.google.com ~all",), None)
    assert got[2] == ("dkim", "google._domainkey.shop.dev", "found", "nslookup",
                      ("v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A",), "google")
    assert [(t, s) for t, _, s, *_ in rows(load("nslookup_nxdomain.txt"))] == [("dmarc", "missing"), ("mx", "missing")]


def test_powershell_cut_off_rows():
    res = load("resolve_dnsname_table.txt")
    dkim = next(r for r in res.records if r.type == "dkim")
    assert (dkim.state, dkim.source, dkim.note, dkim.selector) == ("truncated", "powershell", "cut off by PowerShell", "s1")
    assert "Run Resolve-DnsName s1._domainkey.shop.dev -Type TXT | Select-Object -ExpandProperty Strings" in res.warnings


def test_zone_bare_values_and_escapes():
    assert rows(load("zone_multiline.txt"))[0][4] == ("v=DKIM1; k=rsa; p=AAAABBBB",)
    assert rows(load("bare_values.txt")) == [
        ("spf", "shop.dev", "found", "pasted", ("v=spf1 include:mailgun.org ~all",), None),
        ("dmarc", "_dmarc.shop.dev", "found", "pasted", ("v=DMARC1; p=none",), None),
        ("dkim", "(unnamed selector)", "found", "pasted", ("v=DKIM1; k=rsa; p=MIGfMA0GCSqG SIb3DQEBAQUAA4GN",), None)]
    assert len(load("bare_values.txt", ("shop.dev", "other.dev")).unattributed) == 3
    assert decode_txt(r'"a\"b\\c\059" "d"') == 'a"b\\c;d'
    owner = parse_paste('selector1._domainkey.shop.dev "v=DKIM1; p="', ["shop.dev"])
    assert rows(owner)[0][5] == "selector1"


def test_headers_and_selectors():
    res = load("headers_gmail.txt")
    assert res.records == () and res.headers.from_domain == "shop.dev"
    assert header_selectors(res.headers, "shop.dev") == ["s1"]


def test_attribution_and_include_chains():
    text = ("shop.dev. IN TXT \"v=spf1 include:_spf.vendor.dev -all\"\n"
            "_spf.vendor.dev. IN TXT \"v=spf1 include:_s2.vendor.dev -all\"\n"
            "_s2.vendor.dev. IN TXT \"v=spf1 ip4:192.0.2.0/24 -all\"\n"
            "x.vendor.dev. IN TXT \"v=spf1 -all\"\n")
    res = parse_paste(text, ["shop.dev"])
    assert [r.name for r in res.records] == ["shop.dev", "_spf.vendor.dev", "_s2.vendor.dev"]
    assert res.unattributed == ("x.vendor.dev",)
    mixed = load("mixed_two_domains.txt", ("shop.dev", "other.dev"))
    assert [r.name for r in mixed.records] == ["shop.dev", "_dmarc.other.dev"] and mixed.unattributed == ("unrelated.dev",)


def test_declared_absent_and_garbage_and_caps():
    res = parse_paste("v=spf1 -all", ["shop.dev"], declared_absent={"shop.dev": ["dmarc", "spf"]})
    assert rows(res)[1][:4] == ("dmarc", "_dmarc.shop.dev", "missing", "declared_absent")
    assert "You said there is no SPF record for shop.dev, but one was pasted" in res.warnings
    junk = load("garbage.txt")
    assert junk.records == () and junk.unrecognised_lines == 6
    lines = "\n".join(f"s{i}._domainkey.shop.dev. IN TXT \"v=DKIM1; p=\"" for i in range(501))
    big = parse_paste(lines, ["shop.dev"])
    assert len(big.records) == 50 and "Only the first 500 lines were read" in big.warnings
    assert "Only the first 50 records were used" in big.warnings
    long = parse_paste("v=spf1 " + "ip4:192.0.2.1 " * 400 + "-all", ["shop.dev"])
    assert (long.records[0].state, long.records[0].note) == ("truncated", "longer than 4096 characters")


def test_bom_crlf_and_nul_are_normalised():
    raw = (PASTE / "dig_answer.txt").read_text("utf-8")
    assert rows(parse_paste("\ufeff" + raw.replace("\n", "\r\n").replace("~all", "~a\x00ll"), ["shop.dev"])) == rows(load("dig_answer.txt"))
```

(The unnamed bare DKIM value's `name` is `"(unnamed selector)"`; `owner_name` is not called for it.)

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest tests/unit/email/test_paste.py -q` → FAIL (`ModuleNotFoundError: No module named 'app.email.paste'`).
- [ ] **Step 3: Implement `paste.py`** per Interfaces: a single pass over lines with one recogniser function per input style returning `(consumed_lines, candidates)`; then attribution over all candidates (fixed-point over include targets, at most `MAX_RECORDS` rounds); only bounded regexes (`[ \t]` instead of `\s` where `re.M` applies, every quantifier bounded).
- [ ] **Step 4: Run the tests, then the gates** — PASS; gates clean.
- [ ] **Step 5: Commit** — `feat(email): read pasted dig, nslookup, Resolve-DnsName, zone, bare and header text`

### Task M6-B06: Rule table, exact remediation text and finding drafts

**Files:**
- Create: `backend/app/email/rules.py`
- Test: `backend/tests/unit/email/test_rules.py`

**Interfaces:**
- Consumes: M6-B01 `Issue`, `Source`, `clean_text`, `SNIPPET_MAX`, `PARAM_MAX`; `app.findings.schema.FindingDraft`; `app.findings.categories.CATEGORY_META` (OWASP of `email_auth`).
- Produces: `RULE_PREFIX = "vibescan.email."`; `SOURCE_TOOL = "email"`; `CATEGORY = "email_auth"`; `@dataclass(frozen=True) Rule(id: str, severity: str, confidence: str, cwe: str, title: str, remediation: str)` (`cwe` like `"CWE-290"`); `RULES: dict[str, Rule]` keyed by the short id (`"spf.missing"`), exactly the 53 rows of spec §8.3 in table order; `PLACEHOLDERS = frozenset({"domain","name","value","selector","bits","count","target","method","result","policy"})`; `SEE_ALLOWLIST = ("https://www.rfc-editor.org/", "https://datatracker.ietf.org/")`; `render(template: str, params: Mapping[str, str]) -> str` (`str.format_map` over a mapping returning `"?"` for missing keys; every value `clean_text(v, PARAM_MAX)`); `confidence_for(rule: Rule, source: Source) -> str` (one step lower — high→medium→low, min low — when `source in ("declared_absent", "header", "powershell")`); `subject_of(issue: Issue) -> str` (Plan decision 11; R94: a subject longer than 300 chars becomes its first 283 chars + `"~"` + the first 16 hex chars of `sha1(full subject)`, exactly 300); `to_draft(issue, *, query=None) -> FindingDraft`.

`to_draft` fields (spec §8.1, exact): `category="email_auth"`; `title=render(rule.title, {"domain": issue.domain, **issue.params})`; `severity` and `severity_static` = `rule.severity`; `confidence=confidence_for(rule, issue.source)`; `cwe=rule.cwe`; `owasp=CATEGORY_META["email_auth"]["owasp"]` (`"A05:2021"`); `file=None`, `line_start=None`, `line_end=None`; `snippet=clean_text(issue.raw, SNIPPET_MAX)` (`issue.raw` is the record text or `"(no record at <name>)"` / `"(not looked up: <reason>)"`, set by the check modules); `context=[]`; `evidence={"subject", "domain", "record", "name", "source", "state", "params"}` plus `"selector"` when set and `"query"` when the caller passes one (the live obs's `{rcode, ms, resolver}`); hence the signature `to_draft(issue: Issue, *, query: Mapping[str, object] | None = None) -> FindingDraft`; `remediation=render(rule.remediation, ...)`; `source_tool="email"`; `rule_id=RULE_PREFIX + issue.rule`.

- [ ] **Step 1: Write the failing tests** (`test_rules.py`; the spec is the golden source)

```python
SPEC = Path(__file__).resolve().parents[4] / "docs" / "superpowers" / "specs" / "2026-11-04-vibescan-m6-email-module-design.md"


def spec_section(start, end):
    text = SPEC.read_text("utf-8")
    return text.split(start, 1)[1].split(end, 1)[0]


def spec_rows():
    rows = []
    for line in spec_section("### 8.3 Rule table", "### 8.4").splitlines():
        if line.startswith("| `") and "." in line.split("`")[1]:
            cells = [c.strip() for c in line.strip("|").split("|")]
            rows.append((cells[0].strip("`"), cells[1], cells[2], f"CWE-{cells[3]}", cells[4].strip("`")))
    return rows


def spec_templates():
    blocks = re.findall(r"```text\n(.*?)```", spec_section("### 8.4", "### 8.5"), re.S)
    parts = re.split(r"^== (\S+) ==\n", "".join(blocks), flags=re.M)
    return {parts[i]: parts[i + 1].strip("\n") for i in range(1, len(parts), 2)}


def test_the_table_is_the_spec_table():
    assert [(r.id, r.severity, r.confidence, r.cwe, r.title) for r in RULES.values()] == spec_rows()
    assert len(RULES) == 53


def test_remediation_is_the_spec_text_verbatim():
    templates = spec_templates()
    assert set(templates) == set(RULES)
    assert {k: r.remediation for k, r in RULES.items()} == templates


def test_templates_have_why_fix_known_placeholders_and_allowlisted_links():
    for rule in RULES.values():
        paragraphs = [p for p in rule.remediation.split("\n\n") if p.strip()]
        assert len(paragraphs) >= 2, rule.id
        names = {f for _, f, _, _ in string.Formatter().parse(rule.title + rule.remediation) if f}
        assert names <= PLACEHOLDERS, rule.id
        last = rule.remediation.splitlines()[-1]
        if last.startswith("See: "):
            assert last[5:].startswith(SEE_ALLOWLIST), rule.id


def test_draft_shape():
    issue = Issue("spf.all_pass", "shop.dev", "spf", "shop.dev", {}, "v=spf1 +all", source="nslookup")
    d = to_draft(issue, query={"rcode": "NOERROR", "ms": 3, "resolver": "127.0.0.1"})
    assert (d.category, d.severity, d.severity_static, d.confidence, d.cwe, d.owasp) == (
        "email_auth", "critical", "critical", "high", "CWE-290", "A05:2021")
    assert (d.file, d.line_start, d.line_end, d.context, d.source_tool, d.rule_id) == (
        None, None, None, [], "email", "vibescan.email.spf.all_pass")
    assert d.title == "SPF lets any server send mail as shop.dev" and d.snippet == "v=spf1 +all"
    assert d.evidence == {"subject": "shop.dev", "domain": "shop.dev", "record": "spf", "name": "shop.dev",
                          "source": "nslookup", "state": "found", "params": {},
                          "query": {"rcode": "NOERROR", "ms": 3, "resolver": "127.0.0.1"}}
    assert d.remediation.startswith("The SPF record of shop.dev ends in +all")


@pytest.mark.parametrize("source,conf", [("pasted", "high"), ("declared_absent", "medium"), ("header", "medium"),
                                         ("powershell", "medium"), ("live", "high")])
def test_confidence_lowering(source, conf):
    issue = Issue("dmarc.missing", "shop.dev", "dmarc", "_dmarc.shop.dev", {}, "(no record at _dmarc.shop.dev)", source=source)
    assert to_draft(issue).confidence == conf
    assert confidence_for(RULES["dkim.none_found"], "header") == "low"


def test_subjects_and_param_cleaning():
    a = Issue("spf.include_unverified", "shop.dev", "spf", "shop.dev", {"target": "_spf.a.dev", "value": "not pasted"}, "")
    b = Issue("spf.include_unverified", "shop.dev", "spf", "shop.dev", {"target": "_spf.b.dev", "value": "not pasted"}, "")
    assert (subject_of(a), subject_of(b)) == ("shop.dev#_spf.a.dev", "shop.dev#_spf.b.dev")
    evil = Issue("spf.syntax", "shop.dev", "spf", "shop.dev", {"value": "x\u202ey\x07" + "z" * 300}, "v=spf1 x")
    title, body = to_draft(evil).title, to_draft(evil).remediation
    assert "\u202e" not in body and "\x07" not in body and "x\ufffdy\ufffd" in body
    assert len(render("{value}", evil.params)) == 120 and render("{nope}", {}) == "?"
```

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest tests/unit/email/test_rules.py -q` → FAIL (`ModuleNotFoundError`).
- [ ] **Step 3: Implement `rules.py`**: the 53 `Rule`s with the §8.3 values and the §8.4 text copied verbatim into triple-quoted strings (no edits to wording or punctuation; the golden test is the check).
- [ ] **Step 4: Run the tests, then the gates** — PASS; gates clean.
- [ ] **Step 5: Commit** — `feat(email): rule table with the exact remediation text and finding drafts`

### Task M6-B07: Domain evaluation, coverage, explained terms and the `summary.email` block

**Files:**
- Create: `backend/app/email/explain.py`, `backend/app/email/evaluate.py`
- Create (tests): `backend/tests/unit/email/vectors.py` (`KEYS`, `GOOGLE`, `NET` moved here from `test_spf.py`/`test_dkim.py`, which now import them)
- Modify: `backend/tests/unit/email/test_spf.py`, `backend/tests/unit/email/test_dkim.py` (imports only)
- Test: `backend/tests/unit/email/test_explain.py`, `backend/tests/unit/email/test_evaluate.py`

**Interfaces:**
- Consumes: M6-B01..B06 (`Observations`, `RecordObs`, `Issue`, `CORE_RECORDS`, `RECORD_TYPES`, `registrable`, `owner_name`, `spf_walk`, `spf_issues`, `parse_spf`, `dmarc_issues`, `parse_dmarc`, `dkim_issues`, `parse_dkim`, `mx_issues`, `has_mx`, `mta_sts_issues`, `tls_rpt_issues`, `bimi_issues`, `HeaderFacts`, `header_issues`, `header_selectors`, `to_draft`, `subject_of`, `clean_text`, `RAW_SUMMARY_MAX`); `coverage.EMAIL_REASON_CODES`.
- Produces (`explain.py`): `@dataclass(frozen=True) Term(text: str, meaning: str, lookups: int | None = None, rule: str | None = None)`; `MAX_RECORD_TERMS = 40`; `PROVIDER_INCLUDES: dict[str, str]` (spec §8.5 list: `_spf.google.com` "Google Workspace", `spf.protection.outlook.com` "Microsoft 365", `sendgrid.net` "SendGrid", `mailgun.org` "Mailgun", `amazonses.com` "Amazon SES", `spf.mandrillapp.com` "Mailchimp Transactional", `zoho.com`/`zohomail.com` "Zoho", `spf.brevo.com` "Brevo", `mail.zendesk.com` "Zendesk", `_spf.salesforce.com` "Salesforce"); `explain_record(view_type: RecordType, value: str, issues: Sequence[Issue], *, walk: SpfWalk | None = None) -> tuple[Term, ...]` (a term's `rule` is the short id of the first issue whose `terms` contains that term's text, or, for record-level issues, the term that best names it: `all` term for `spf.all_*`/`no_all`, `p=` for `dmarc.p_*`, `pct=` for `pct_partial`, `p=` for DKIM key issues).
- Produces (`evaluate.py`):
  - `@dataclass(frozen=True) RecordView(type, name, state, source, raw: str, selector: str | None, note: str | None, facts: Mapping[str, object], terms: tuple[Term, ...], issue_keys: tuple[tuple[str, str], ...])` (`issue_keys` = `(RULE_PREFIX + rule, subject_of(issue))` of its issues).
  - `@dataclass(frozen=True) DomainResult(domain, org_domain, issues: tuple[Issue, ...], records: tuple[RecordView, ...], not_checked: tuple[RecordType, ...], reason: str | None, selectors_tried: int, selectors_note: str | None, message: Mapping[str, object] | None, errors: tuple[str, ...])`.
  - `evaluate_domain(domain: str, obs: Observations, *, mode: Literal["pasted", "live"], headers: HeaderFacts | None = None, selectors_tried: int = 0, wildcard: bool = False) -> DomainResult`.
  - `drafts_for(result: DomainResult, obs: Observations) -> list[FindingDraft]` (`to_draft(issue, query=<the issue's obs>.query)`; issues de-duplicated on `(rule, subject)`, first wins).
  - `coverage_for(results: Sequence[DomainResult], *, dns_problem: bool) -> tuple[dict[str, str], dict[str, str]]` → `({"email_auth": "ran"|"partial"}, {"email_auth": reason} or {})`.
  - `any_evaluated(results: Sequence[DomainResult]) -> bool` — True when at least one record view of any domain is `found` or `missing` (R102: such a check is graded even when coverage is partial).
  - `email_block(mode: str, results: Sequence[DomainResult], finding_ids: Mapping[tuple[str, str], int], dns: Mapping[str, object] | None) -> dict` — exactly the spec §9.3 shape (`{"mode", "domains": [{"domain", "org_domain", "records": [{"type", "name", "state", "source", "selector", "note", "raw", "facts", "terms": [{"text", "meaning", "lookups", "rule"}], "finding_ids"}], "not_checked", "selectors_tried", "selectors_note", "message"}], "dns"}`), raw ≤ 2048 chars, ≤ 30 records and 40 terms per domain, ≤ 5 domains.

Evaluation rules: records in the order SPF, DMARC, DKIM (one per selector), MX, MTA-STS (TXT, then policy), TLS-RPT, BIMI; header issues last. Each record type's check runs in its own `try/except Exception` (`log.exception`): on error that record becomes `unverified`, its issues are dropped and `errors` gets `"Could not evaluate the <TYPE> record of <domain> (internal error)"`. `not_checked` = the seven public types (`spf dmarc dkim mx mta_sts tls_rpt bimi`) without a record view in a state other than `not_provided`. `reason`: `"dns_incomplete"` when any record is `lookup_failed`/`refused`; else in pasted mode `"records_not_provided"` when a core record is absent / `not_provided` / `truncated` / `unverified` or an SPF include is unverified; else None. `coverage_for`: any domain reason or `dns_problem` → partial; `dns_incomplete` wins (Plan decision 13). `selectors_note`: wildcard → `"This domain answers every name; selectors were not guessed"`; pasted with header selectors not pasted → `"Selector s1 signed this message — paste s1._domainkey.shop.dev to check its key"` (first one). Facts: SPF `{"lookups", "lookups_exact", "all"}`, DMARC `{"policy", "pct", "inherited_from"}`, DKIM `{"key_type", "bits"}`, others `{}`. `message` = `{"from": from_domain, "results": [{"method", "result"}]}` when headers were pasted.


- [ ] **Step 1: Write the failing tests** (`test_evaluate.py`, `test_explain.py`)

```python
def r(type_, name, *values, state="found", source="pasted", selector=None, query=None):
    return RecordObs(type_, name, state, source, tuple(values), selector=selector, query=query)


def ev(*recs, mode="pasted", **kw):
    return evaluate_domain("shop.dev", Observations(recs), mode=mode, **kw)


def test_a_lone_pasted_spf_is_partial_and_never_says_missing():           # anti-goal (a)
    res = ev(r("spf", "shop.dev", "v=spf1 -all"))
    assert [i.rule for i in res.issues] == [] and res.reason == "records_not_provided"
    assert res.not_checked == ("dmarc", "dkim", "mx", "mta_sts", "tls_rpt", "bimi")
    assert coverage_for([res], dns_problem=False) == ({"email_auth": "partial"}, {"email_auth": "records_not_provided"})


def test_any_evaluated_decides_whether_a_partial_check_is_graded():          # R102
    assert any_evaluated([ev(r("spf", "shop.dev", "v=spf1 -all"))])
    assert any_evaluated([ev(r("dmarc", "_dmarc.shop.dev", state="missing", source="dig"))])
    assert not any_evaluated([ev(headers=parse_headers("From: a@shop.dev"))])
    assert not any_evaluated([ev(r("spf", "shop.dev", "v=spf1 inc", state="truncated", source="powershell"))])


def test_an_unpasted_include_is_unverified_with_a_lower_bound():          # (b)
    res = ev(r("spf", "shop.dev", "v=spf1 include:_spf.google.com -all"), r("dmarc", "_dmarc.shop.dev", "v=DMARC1; p=reject; rua=mailto:d@shop.dev"),
             r("dkim", "s1._domainkey.shop.dev", "v=DKIM1; p=", selector="s1"))
    assert "spf.include_unverified" in [i.rule for i in res.issues]
    assert res.records[0].facts == {"lookups": 1, "lookups_exact": False, "all": "-all"} and res.reason == "records_not_provided"


def test_servfail_is_lookup_failed_never_missing():                       # (c)
    res = ev(r("spf", "shop.dev", "v=spf1 -all", source="live"), r("dmarc", "_dmarc.shop.dev", state="lookup_failed", source="live"),
             mode="live", selectors_tried=21)
    assert "dmarc.missing" not in [i.rule for i in res.issues] and res.reason == "dns_incomplete"
    assert coverage_for([res], dns_problem=False)[1] == {"email_auth": "dns_incomplete"}


def test_declared_absent_dmarc_is_missing_with_medium_confidence():        # (d)
    res = ev(r("dmarc", "_dmarc.shop.dev", state="missing", source="declared_absent"))
    [d] = [d for d in drafts_for(res, Observations([])) if d.rule_id == "vibescan.email.dmarc.missing"]
    assert d.confidence == "medium" and d.snippet == "(no record at _dmarc.shop.dev)"


def test_a_full_good_paste_runs_and_the_block_has_the_spec_shape():
    good = [r("spf", "shop.dev", "v=spf1 ip4:192.0.2.0/24 -all"), r("dmarc", "_dmarc.shop.dev", "v=DMARC1; p=reject; rua=mailto:d@shop.dev"),
            r("dkim", "s1._domainkey.shop.dev", f"v=DKIM1; p={KEYS['rsa2048_spki']}", selector="s1")]
    res = ev(*good)
    assert res.issues == () and res.reason is None and coverage_for([res], dns_problem=True)[0] == {"email_auth": "partial"}
    block = email_block("pasted", [res], {}, None)
    assert set(block) == {"mode", "domains", "dns"} and block["domains"][0]["records"][0]["type"] == "spf"
    assert set(block["domains"][0]["records"][0]) == {"type", "name", "state", "source", "selector", "note", "raw", "facts", "terms", "finding_ids"}


def test_finding_ids_land_on_their_record():
    res = ev(r("spf", "shop.dev", "v=spf1 +all"))
    key = res.records[0].issue_keys[0]
    assert key == ("vibescan.email.spf.all_pass", "shop.dev")
    assert email_block("pasted", [res], {key: 41}, None)["domains"][0]["records"][0]["finding_ids"] == [41]


def test_a_crashing_check_makes_its_record_unverified(monkeypatch):
    monkeypatch.setattr(evaluate, "dmarc_issues", lambda *a, **k: 1 / 0)
    res = ev(r("dmarc", "_dmarc.shop.dev", "v=DMARC1; p=none"))
    dmarc = next(v for v in res.records if v.type == "dmarc")
    assert dmarc.state == "unverified" and res.errors == ("Could not evaluate the DMARC record of shop.dev (internal error)",)


def test_wildcard_and_header_selector_notes():
    assert ev(mode="live", wildcard=True).selectors_note == "This domain answers every name; selectors were not guessed"
    facts = parse_headers("From: a@shop.dev\nDKIM-Signature: v=1; a=rsa-sha256; d=shop.dev; s=s1; b=x")
    res = ev(headers=facts)
    assert res.selectors_note == "Selector s1 signed this message — paste s1._domainkey.shop.dev to check its key"
    assert res.message == {"from": "shop.dev", "results": []}


def test_live_query_facts_reach_the_evidence():
    q = {"rcode": "NOERROR", "ms": 4, "resolver": "127.0.0.1"}
    res = ev(r("spf", "shop.dev", "v=spf1 +all", source="live", query=q), mode="live")
    assert drafts_for(res, Observations([r("spf", "shop.dev", "v=spf1 +all", source="live", query=q)]))[0].evidence["query"] == q
```

```python
def test_pinned_meanings():
    walk = spf_walk("shop.dev", Observations([r("spf", "shop.dev", "v=spf1 include:_spf.google.com ~all"), GOOGLE, *NET]))
    terms = explain_record("spf", "v=spf1 include:_spf.google.com ~all", [], walk=walk)
    assert [(t.text, t.meaning) for t in terms[1:]] == [
        ("include:_spf.google.com", "Also allows the servers listed by _spf.google.com (Google Workspace). 1 lookup, plus 3 inside it."),
        ("~all", "Mail from any other server: soft fail (usually delivered, marked suspicious).")]
    dm = {t.text: t.meaning for t in explain_record("dmarc", "v=DMARC1; p=none; rua=mailto:d@example.com", [])}
    assert dm["p=none"] == "Policy: only report failures, deliver anyway."
    assert dm["rua=mailto:d@example.com"] == "Send daily summary reports to d@example.com."
    assert explain_record("dkim", f"v=DKIM1; p={KEYS['rsa2048_spki']}", [])[-1].meaning == "RSA public key, 2048 bits."


@pytest.mark.parametrize("value", ["v=spf1 +all", "v=spf1 -all", "v=spf1 ?all", "v=spf1 a mx ptr ip4:192.0.2.1 ip6:2001:db8::1 exists:x.dev redirect=y.dev exp=z.dev foo=bar"])
def test_every_spf_term_has_a_meaning(value):
    assert all(0 < len(t.meaning) <= 200 for t in explain_record("spf", value, []))


def test_every_dmarc_and_dkim_tag_has_a_meaning():
    dmarc = "v=DMARC1; p=reject; sp=none; np=reject; pct=50; rua=mailto:a@x.dev; ruf=mailto:b@x.dev; adkim=s; aspf=r; fo=1; rf=afrf; ri=86400; t=y; zz=1"
    dkim = "v=DKIM1; h=sha256; k=rsa; n=note; p=; s=email; t=y:s"
    for value, kind in ((dmarc, "dmarc"), (dkim, "dkim")):
        assert all(0 < len(t.meaning) <= 200 for t in explain_record(kind, value, []))


def test_a_rule_highlights_its_term_and_caps():
    issue = Issue("spf.all_pass", "shop.dev", "spf", "shop.dev", {}, "v=spf1 +all")
    assert explain_record("spf", "v=spf1 +all", [issue])[-1].rule == "spf.all_pass"
    assert len(explain_record("spf", "v=spf1 " + "ip4:192.0.2.1 " * 60 + "-all", [])) == 40
```

(`GOOGLE`, `NET`, `KEYS` come from `tests/unit/email/vectors.py`.)

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest tests/unit/email/test_evaluate.py tests/unit/email/test_explain.py -q` → FAIL (`ModuleNotFoundError`).
- [ ] **Step 3: Implement `explain.py` and `evaluate.py`** per Interfaces (`evaluate.py` imports the check functions as module attributes — `from app.email.dmarc import dmarc_issues` — so the monkeypatch in the crash test replaces `evaluate.dmarc_issues`).
- [ ] **Step 4: Run the tests, then the gates** — PASS; gates clean.
- [ ] **Step 5: Commit** — `feat(email): per-domain evaluation, coverage, explained terms and the summary block`

### Task M6-B08: Live resolver (dnspython wire queries inside a `netpolicy` egress session)

**Files:**
- Create: `backend/app/email/selectors.py`, `backend/app/email/live.py`
- Test: `backend/tests/unit/email/test_live.py`

**Interfaces:**
- Consumes: M6-B01 `RecordObs`, `normalise_target`, `owner_name`, `registrable`, `NameRefused`, `MAX_VALUE_CHARS`, `spf.is_spf`, `spf.parse_spf`, `spf.include_targets`; M6-B03 `dmarc.looks_like_dmarc`, `parse_dmarc`, `rua_domains`, `dkim.parse_dkim`, `usable`; M6-B02 `FakeDns` (tests); M6-B07 `evaluate_domain` and `vectors.KEYS` (tests only); foundation `netpolicy.egress_session`, `EgressDenied`, `log_egress`, `EMAIL_CAPS`, `dns_live_allowed`; `ScanEvents`; `CancelToken`, `ScanCancelled`; `read_settings`; `Settings.dns_resolver_for_tests`.
- Produces (`selectors.py`): `COMMON_SELECTORS = ("selector1", "selector2", "google", "s1", "s2", "smtpapi", "k1", "k2", "k3", "mandrill", "zoho", "mg", "mailgun", "pic", "krs", "smtp", "default", "dkim", "mail", "resend")`; `PROVIDER_SELECTORS = {"sendgrid": ("s1", "s2", "smtpapi"), "mailgun": ("smtp", "mg", "mailgun", "k1", "pic"), "google": ("google",), "microsoft": ("selector1", "selector2"), "ses": (), "postmark": (), "resend": ("resend",), "zoho": ("zoho", "zmail"), "mandrill": ("mandrill",)}`; `selector_order(requested: Sequence[str], header: Sequence[str], providers: Sequence[str], *, guess: bool) -> list[str]` (de-duplicated, that order, common list last and only when `guess`).
- Produces (`live.py`):
  - `@dataclass(frozen=True) Resolver(ip: str, port: int = 53)` with `label` (`"192.168.1.1"`, or `"127.0.0.1:5353"` when the port is not 53).
  - `class NoResolver(Exception)`; `NO_RESOLVER_TEXT = "VibeScan could not find this PC's DNS resolver"`; `NO_RESOLVER_HINT = "Check your network connection, or paste the records instead"`.
  - `discover_resolvers(settings: Settings) -> list[Resolver]` — `dns_resolver_for_tests` set → `[Resolver("127.0.0.1", port)]` and nothing else is called; else `dns.resolver.Resolver(configure=True).nameservers`, de-duplicated, first 3 (IPv6 with zone kept as text); raising or empty → `NoResolver`.
  - `class OptIn(sf, *, ttl_s: float = 1.0, clock=time.monotonic)`; `__call__() -> bool` = `netpolicy.dns_live_allowed(read_settings(sf))`, re-read at most every `ttl_s`.
  - `random_label() -> str` (`secrets.token_hex(8)`; tests monkeypatch it).
  - `@dataclass(frozen=True) QueryLog(qname, qtype, transport, resolver, rcode, answers: int, ms: int, outcome: str)`.
  - `@dataclass LiveResult(records: list[RecordObs], queries: list[QueryLog], capped: bool, denied: int, stopped: str | None, wall_s: float, wildcard: dict[str, bool], selectors_tried: dict[str, int], refused: list[str])` with `diagnostic(resolvers) -> dict` (`{"resolvers": [labels], "queries": [≤ 120 QueryLog dicts], "capped", "denied", "wall_s"}`) and `dns_block(resolvers) -> dict` (`{"resolvers", "queries": len(queries), "capped", "wall_s"}`).
  - `async run_live(domains: Sequence[str], *, resolvers: Sequence[Resolver], events: ScanEvents, scan_id: str, cancel: CancelToken, opt_in: Callable[[], bool], selectors: Mapping[str, Sequence[str]], header_selectors: Mapping[str, Sequence[str]], providers: Sequence[str], progress: Callable[[int, int], None] | None = None) -> LiveResult` — raises `ScanCancelled` when `cancel` is set.

Query plan per domain (domains one after another; spec §6.3, later steps dropped first): (1) `TXT <d>`, `TXT _dmarc.<d>`, `MX <d>` concurrently; (2) SPF include/redirect targets breadth-first by depth, each through `normalise_target` (refused → `RecordObs("spf", t, "refused", "live", note="a private name")`, no packet), while depth ≤ `spf_max_depth` and the running lookup count stays ≤ `spf_max_lookups`, each target once; (3) one wildcard probe `TXT <random_label()>._domainkey.<d>` — a TXT answer means wildcard: selectors are then only the requested + header ones; then `selector_order(...)` in batches of `max_concurrency`, stopping after the batch in which 2 usable keys were seen or at `max_selectors` (`selectors_tried` = names queried); (4) `TXT _dmarc.<registrable(d)>` when (1)'s DMARC is missing and the org differs; (5) `_mta-sts.<d>`, `_smtp._tls.<d>`, `default._bimi.<d>` TXT concurrently; (6) `TXT <d>._report._dmarc.<rua>` for up to `max_rua_auth` external rua domains.

One name/type: `dns.message.make_query(dns.name.from_text(qname, origin=dns.name.root), rdtype, use_edns=0, payload=caps.edns_payload, want_dnssec=False)`; up to `caps.attempts` UDP attempts (attempt 2 to the next resolver when there is one), each with timeout `min(caps.query_timeout_s, lifetime left)` of `caps.name_lifetime_s`; a TC reply → one `dns.asyncquery.tcp` to the same resolver (`caps.tcp_timeout_s`). Before every packet: `session.check()`, `session.count("queries")`, the per-domain counter (`caps.max_queries_per_domain`), then `async with session.slot()`; the send runs as a task tracked with `session.track(_TaskCloser(task))` (Plan decision 5). After every packet exactly one `log_egress(events, "email", ip, port, transport, outcome=..., purpose="dns", ms=..., detail=f"{qtype} {qname}: {text}", level=...)`. Outcomes / detail text / level: `ok` "1 record" / "N records" / info; `nxdomain` "no such name" / info; `nodata` "no TXT record" (or MX) / info; `servfail`, `refused` "SERVFAIL"/"REFUSED" / warn; `error` the rcode text / warn; `timeout` "timed out" / warn; `unreachable` "no answer from this resolver" (`ConnectionResetError`/`OSError`, Windows ICMP) / warn; `truncated` "answer cut, retrying over TCP" / info.

Mapping to `RecordObs` (`source="live"`, `query={"rcode", "ms", "resolver"}` of the last packet): NOERROR with RRs → `found` (CNAME chain: `note="via CNAME to <final owner>"`; > 50 RRs or a TXT over `MAX_VALUE_CHARS` → first 50 / cut value, `note="answer cut"`); apex, `_dmarc`, DKIM, `_mta-sts`, `_smtp._tls`, BIMI keep only values carrying their tag and become `missing` when none does; SPF include targets keep every TXT string; NXDOMAIN or no data → `missing`; failures → `lookup_failed` with `note` "SERVFAIL"/"REFUSED"/"timed out"/"no answer from this resolver"; not sent because of a cap → `lookup_failed` note `"not looked up: limit reached"`, opt-in off → `"not looked up: live lookups were turned off"`, wall clock → `"not looked up: time limit reached"` Such `lookup_failed` obs are written for every fixed name of the plan not yet sent (apex, `_dmarc`, MX, include targets already known, `_mta-sts`, `_smtp._tls`, BIMI, requested and header selectors), never for guessed selectors. Plain warn events (once each): `"Stopped after N DNS lookups (the limit for one check)"`, `"Stopped looking up <d> after 40 lookups"`, `"Live DNS lookups were turned off in Settings; stopped after N lookups"`, `"Stopped after 60 s (the time limit for one check)"`, `"Not looked up: <name> is a private name"` (at most 10, then `"…and N more private names were not looked up"`). Final plain info event: `"Looked up N DNS names via <labels joined ', '> in X.X s"` (N = distinct name/type pairs sent).

- [ ] **Step 1: Write the failing tests** (`test_live.py`)

```python
@pytest.fixture(autouse=True)
def fast_caps(monkeypatch):
    monkeypatch.setattr(netpolicy, "EMAIL_CAPS", replace(netpolicy.EMAIL_CAPS, query_timeout_s=0.2, name_lifetime_s=0.6, tcp_timeout_s=0.5))
    monkeypatch.setattr(live, "random_label", lambda: "0123456789abcdef")


KEY = f"v=DKIM1; p={KEYS['rsa2048_spki']}"
ZONE = {("shop.dev", "TXT"): answer("v=spf1 include:_spf.mail.dev -all", "google-site-verification=x"),
        ("_dmarc.shop.dev", "TXT"): answer("v=DMARC1; p=reject; rua=mailto:d@reports.dev"),
        ("shop.dev", "MX"): answer("10 mx1.shop.dev."), ("_spf.mail.dev", "TXT"): answer("v=spf1 ip4:192.0.2.0/24 -all"),
        ("s1._domainkey.shop.dev", "TXT"): answer(KEY), ("s2._domainkey.shop.dev", "TXT"): answer(KEY),
        ("shop.dev._report._dmarc.reports.dev", "TXT"): answer("v=DMARC1")}


async def go(fake, sf, domains=("shop.dev",), *, cancel=None, opt_in=lambda: True, selectors=None, resolvers=None):
    sid = seed_scan(sf, None, kind="email", status="running", target={"label": "Email · shop.dev"})
    res = await run_live(list(domains), resolvers=resolvers or [Resolver("127.0.0.1", fake.port)], events=ScanEvents(sf, sid),
                         scan_id=sid, cancel=cancel or CancelToken(), opt_in=opt_in, selectors=selectors or {},
                         header_selectors={}, providers=())
    with sf() as s:
        rows = s.scalars(select(ScanEvent).where(ScanEvent.scan_id == sid).order_by(ScanEvent.id)).all()
    return res, [e for e in rows if e.type == "egress"], [e for e in rows if e.type is None]


def obs_of(res, type_, name):
    return next(r for r in res.records if r.type == type_ and r.name == name)


async def test_the_full_plan_for_one_domain(session_factory):
    with FakeDns(dict(ZONE)) as fake:
        res, egress, plain = await go(fake, session_factory)
    names = [(s.rtype, s.name) for s in fake.seen]
    steps = [set(names[0:3]), set(names[3:4]), set(names[4:5]), set(names[5:13]), set(names[13:16]), set(names[16:])]
    assert steps == [{("TXT", "shop.dev"), ("TXT", "_dmarc.shop.dev"), ("MX", "shop.dev")}, {("TXT", "_spf.mail.dev")},
                     {("TXT", "0123456789abcdef._domainkey.shop.dev")},
                     {("TXT", f"{s}._domainkey.shop.dev") for s in COMMON_SELECTORS[:8]},
                     {("TXT", "_mta-sts.shop.dev"), ("TXT", "_smtp._tls.shop.dev"), ("TXT", "default._bimi.shop.dev")},
                     {("TXT", "shop.dev._report._dmarc.reports.dev")}]
    assert len(egress) == len(fake.seen) == 17 and all(e.file == f"127.0.0.1:{fake.port}" for e in egress)
    assert any(e.message.startswith(f"udp 127.0.0.1:{fake.port} → ok (") and e.message.endswith("· TXT _dmarc.shop.dev: 1 record") for e in egress)
    assert obs_of(res, "spf", "shop.dev").values == ("v=spf1 include:_spf.mail.dev -all",)
    assert res.selectors_tried == {"shop.dev": 8} and res.wildcard == {"shop.dev": False} and not res.capped
    assert plain[-1].message.startswith(f"Looked up 17 DNS names via 127.0.0.1:{fake.port} in ")


async def test_a_timeout_on_one_name_fails_only_that_record(session_factory):
    with FakeDns({**ZONE, ("shop.dev", "MX"): drop()}) as fake:
        res, egress, _ = await go(fake, session_factory)
    mx = obs_of(res, "mx", "shop.dev")
    assert (mx.state, mx.note) == ("lookup_failed", "timed out")
    assert [e.message.split(" → ")[1].split(" ")[0] for e in egress if "MX shop.dev" in e.message] == ["timeout", "timeout"]
    assert obs_of(res, "dmarc", "_dmarc.shop.dev").state == "found"
    result = evaluate_domain("shop.dev", Observations(res.records), mode="live", selectors_tried=8)
    assert result.reason == "dns_incomplete" and "mx.missing" not in [i.rule for i in result.issues]


async def test_multi_string_txt_answer_is_joined(session_factory):
    with FakeDns({**ZONE, ("_dmarc.shop.dev", "TXT"): answer(("v=DMARC1; p=rej", "ect; rua=mailto:d@shop.dev"))}) as fake:
        res, _, _ = await go(fake, session_factory)
    assert obs_of(res, "dmarc", "_dmarc.shop.dev").values == ("v=DMARC1; p=reject; rua=mailto:d@shop.dev",)


async def test_cancel_during_a_slow_answer_stops_within_a_second(session_factory):
    token = CancelToken()
    with FakeDns({("shop.dev", "TXT"): delay(5, answer("v=spf1 -all"))}) as fake:
        asyncio.get_running_loop().call_later(0.2, token.set)
        t = time.monotonic()
        with pytest.raises(ScanCancelled):
            await go(fake, session_factory, cancel=token)
    assert time.monotonic() - t < 1.2


async def test_switching_the_opt_in_off_stops_further_lookups(session_factory):
    allowed = [True]
    with FakeDns(dict(ZONE)) as fake:
        fake.on_query = lambda seen, n: allowed.__setitem__(0, n < 2)
        res, egress, plain = await go(fake, session_factory, opt_in=lambda: allowed[0])
    assert res.stopped == "opt_in_off" and len(fake.seen) <= 4 and len(egress) == len(fake.seen)
    assert any(e.level == "warn" and e.message == f"Live DNS lookups were turned off in Settings; stopped after {len(fake.seen)} lookups" for e in plain)
    assert obs_of(res, "mta_sts", "_mta-sts.shop.dev").note == "not looked up: live lookups were turned off"
```

Also in `test_live.py`, each with the assertion named:
- `test_spf_chain_stops_at_depth_ten` — targets `c{i}.mail.dev` → `include:c{i+1}.mail.dev` for i in 0..11, apex `include:c0.mail.dev` → the fake saw TXT `c0..c9.mail.dev` only.
- `test_an_include_loop_is_queried_once` — `a.mail.dev` → `b.mail.dev` → `a.mail.dev`: each seen once.
- `test_void_include_targets_are_missing` — three include targets NXDOMAIN → three `spf` obs `missing`; `evaluate_domain(... mode="live")` has `spf.void_lookups`.
- `test_truncated_udp_is_retried_over_tcp` — apex `truncate_then_tcp(...)` → seen transports for the apex `["udp", "tcp"]`, egress outcomes `truncated` then `ok`, apex `found`.
- `test_servfail_is_lookup_failed_never_missing` — `_dmarc` `servfail()` → `lookup_failed`, note `"SERVFAIL"`, one `warn` egress row.
- `test_a_reply_with_the_wrong_id_is_ignored` — apex `wrong_id_then_answer(...)` → `found`.
- `test_a_cname_records_the_final_owner` — `s1._domainkey` `cname("s1.dkim.vendor.dev")` → `found`, note `"via CNAME to s1.dkim.vendor.dev"`.
- `test_a_wildcard_zone_is_not_guessed` — the probe name answers TXT → only the requested selector `s9` is queried after the probe; `wildcard == {"shop.dev": True}`.
- `test_the_scan_cap_stops_at_five_packets` — `max_queries_per_scan=5` → `len(fake.seen) == 5`, `capped`, `stopped == "cap_reached"`, later records note `"not looked up: limit reached"`, plain warn `"Stopped after 5 DNS lookups (the limit for one check)"`.
- `test_the_per_domain_cap_leaves_the_next_domain_alone` — `max_queries_per_domain=4`, domains `shop.dev`, `two.dev` → four packets for each, warn `"Stopped looking up shop.dev after 4 lookups"`.
- `test_the_wall_clock_stops_the_phase` — `wall_s=0.5`, apex `delay(3, …)` → returns in < 1.5 s, `stopped == "wall_exceeded"`, apex note `"not looked up: time limit reached"` or `"timed out"`.
- `test_a_private_include_target_never_leaves_the_process` — apex `include:internal.corp` → no seen name contains `internal.corp`; obs `refused`, note `"a private name"`; plain warn `"Not looked up: internal.corp is a private name"`.
- `test_a_closed_resolver_port_fails_cleanly` — `resolvers=[Resolver("127.0.0.1", closed_udp_port())]` → no exception; every record `lookup_failed` with note `"no answer from this resolver"` or `"timed out"`.
- `test_long_answers_are_cut` — 60 TXT RRs at `_spf.mail.dev` → 50 values, note `"answer cut"`.
- `test_discover_resolvers` — with `monkeypatch.setattr(live.dns.resolver, "Resolver", Stub)` (`Stub(configure=True).nameservers == ["192.168.1.1", "192.168.1.1", "fe80::1%en0", "10.0.0.1", "10.0.0.2"]`) → `[Resolver("192.168.1.1"), Resolver("fe80::1%en0"), Resolver("10.0.0.1")]`; a stub raising, or with `[]` → `NoResolver`; with `settings.model_copy(update={"dns_resolver_for_tests": "127.0.0.1:5353"})` → `[Resolver("127.0.0.1", 5353)]` and the stub is never constructed.
- `test_opt_in_reader_caches_for_its_ttl` — `OptIn(sf, ttl_s=10, clock=lambda: now[0])`: flipping `allow_dns_live` with `write_settings` is seen only after `now[0] += 10`.

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest tests/unit/email/test_live.py -q` → FAIL (`ModuleNotFoundError: No module named 'app.email.live'`).
- [ ] **Step 3: Implement `selectors.py` and `live.py`** per Interfaces. Only the dnspython calls allowed by Global Constraints; caps read from `netpolicy.EMAIL_CAPS` at the start of `run_live`; `EgressDenied` from `check()`/`count()` ends the current step with the matching note and sets `stopped` (first reason wins); `ScanCancelled` is raised when `cancel.is_set()` after any awaited step.
- [ ] **Step 4: Run the tests 3× (timing), then the gates** — `cd backend && for i in 1 2 3; do uv run pytest tests/unit/email/test_live.py -q || break; done` → PASS every time; gates clean.
- [ ] **Step 5: Commit** — `feat(email): capped live DNS lookups through the shared egress session`

### Task M6-B09: Sending-domain harvesting (post-inventory step, no lookups)

**Files:**
- Create: `backend/app/email/harvest.py`, `backend/tests/fixtures/projects/mail-vibe/**` (below), `backend/tests/fixtures/projects/mail-vibe/EXPECTED.json`
- Test: `backend/tests/unit/email/test_harvest.py`

**Interfaces:**
- Consumes: M6-B01 `normalise_domain(live=True)`, `NameRefused`, `registrable`, `is_under`; `app.intake.inventory.FileInfo`; foundation `hooks.PostInventoryContext`; `ScanCancelled`.
- Produces: `HARVEST_MAX_FILES = 2000`, `HARVEST_MAX_BYTES = 4 * 1024 * 1024`, `HARVEST_FILE_HEAD = 256 * 1024`, `MAX_DOMAINS = 10`, `MAX_EVIDENCE = 3`, `HARVEST_SOFT_DEADLINE_S = 2.5`; `MAILBOX_PROVIDERS`, `SENDING_PLATFORMS`, `PLACEHOLDER_DOMAINS` (`frozenset`s, spec §7.4 lists verbatim), `PLACEHOLDER_WORDS = ("xxx", "changeme", "placeholder")`, `TEMPLATE_MARKERS = ("${", "{{", "<%", "%s", "%(", "<domain>", "{domain}")`; `PROVIDER_HINTS: tuple[tuple[re.Pattern, str], ...]` (spec §7.3 provider table; names `sendgrid mailgun google microsoft ses postmark resend zoho mandrill`, the same set as M6-B08's `selectors.PROVIDER_SELECTORS` keys — M6-B13 asserts they match); `harvest(src: Path, files: Sequence[FileInfo], *, check: Callable[[], None], clock: Callable[[], float] = time.monotonic) -> list[dict]`; `harvest_step(ctx: PostInventoryContext) -> dict[str, object]` (returns `{"email_domains": harvest(ctx.src, ctx.files, check=ctx.check)}`; when the list is non-empty also `ctx.events.log("inventory", "Found 2 possible sending domains (nothing was looked up)")` — singular `"Found 1 possible sending domain (nothing was looked up)"`).

Rules (spec §7.2–§7.5, binding): files from `ctx.files` with `skipped_reason is None`, in inventory order, at most `HARVEST_MAX_FILES` files and `HARVEST_MAX_BYTES` read in total, first `HARVEST_FILE_HEAD` bytes each, decoded UTF-8 with `errors="replace"`; scope and exclusions exactly as spec §7.2 (case-insensitive path segments; `.env.example` in scope); source files only on lines whose line or 3 lines above match the mail-context pattern; the spec §7.3 patterns with `[ \t]` instead of `\s` and every quantifier bounded; a candidate passes `normalise_domain(live=True)` (refused → dropped) and the §7.4 drops (registrable domain a mailbox provider; a sending platform or a subdomain of one; a placeholder domain or word; a template marker within the 40 chars before the `@` or inside the value). Kept candidates grouped by domain as written; `confidence` = best of its evidence (`high` key/domain-key, `medium` sender/header literal, `low` package.json); evidence sorted (confidence rank, file, line), first 3; `count` = all evidence rows; `providers` = project-wide provider hints, sorted, on every domain; domains ranked by confidence, then count (desc), then name; at most 10. Output dicts exactly `{"domain", "registrable", "confidence", "evidence": [{"file", "line", "kind", "key"}], "count", "providers"}` (`kind ∈ key domain_key sender header package`; `key` the config key or null). No local part is ever stored. `check()` is called before every file. Reading stops after `HARVEST_SOFT_DEADLINE_S` (what was found is returned), so the foundation's 3.0 s deadline is not hit.

Fixture `tests/fixtures/projects/mail-vibe/` (exact content):
- `.env.example`: `MAIL_FROM=noreply@shopmail.dev` / `SENDGRID_API_KEY=changeme` / `EMAIL_HOST=smtp.sendgrid.net` (three lines).
- `backend/settings.py`: `DEBUG = False` / `DEFAULT_FROM_EMAIL = "support@help.shopmail.dev"`.
- `server/mailer.js`: line 1 `const nodemailer = require("nodemailer");`, 2 `const transporter = nodemailer.createTransport({ host: process.env.SMTP_HOST });`, 3 blank, 4 `async function sendReceipt(user) {`, 5 `  await transporter.sendMail({`, 6 `    from: '"Shop" <orders@shopmail.dev>',`, 7 `    to: user.email,`, 8 `  });`, 9 `}`.
- `server/contact.js`: `// email the owner` / `const owner = { from: "someone@gmail.com" };` / ``const template = { from: `noreply@${DOMAIN}` };`` / `const demo = { from: "hello@yourdomain.com" };`.
- `package.json`: `{` / `  "name": "mail-vibe",` / `  "author": "Ann <ann@shopmail.dev>",` / `  "dependencies": { "nodemailer": "^6.9.0" }` / `}`.
- `package-lock.json`: `{"packages": {"node_modules/x": {"author": "dev@lockauthor.dev"}}}`.
- `config/staging.env`: `MAIL_FROM=ops@internal.corp`.
- `tests/test_mail.py`: `DEFAULT_FROM_EMAIL = "t@testonly.dev"`.
- `node_modules/x/index.js`: `// mail` / `module.exports = { from: "a@nodemod.dev" };`.

`EXPECTED.json`:
```json
[{"domain": "shopmail.dev", "registrable": "shopmail.dev", "confidence": "high",
  "evidence": [{"file": ".env.example", "line": 1, "kind": "key", "key": "MAIL_FROM"},
               {"file": "server/mailer.js", "line": 6, "kind": "sender", "key": null},
               {"file": "package.json", "line": 3, "kind": "package", "key": null}],
  "count": 3, "providers": ["sendgrid"]},
 {"domain": "help.shopmail.dev", "registrable": "shopmail.dev", "confidence": "high",
  "evidence": [{"file": "backend/settings.py", "line": 2, "kind": "key", "key": "DEFAULT_FROM_EMAIL"}],
  "count": 1, "providers": ["sendgrid"]}]
```

- [ ] **Step 1: Write the fixture, then the failing tests** (`test_harvest.py`)

```python
MAIL_VIBE = Path(__file__).parents[2] / "fixtures" / "projects" / "mail-vibe"


def inv(root):
    return build_inventory(root)


def test_the_fixture_gives_the_expected_domains():
    got = harvest(MAIL_VIBE, inv(MAIL_VIBE), check=lambda: None)
    assert got == json.loads((MAIL_VIBE / "EXPECTED.json").read_text("utf-8"))
    flat = json.dumps(got)
    assert "@" not in flat and "noreply" not in flat and "gmail.com" not in flat and "internal.corp" not in flat


def test_caps_on_files_and_bytes(tmp_path):
    for i in range(2001):
        (tmp_path / f"f{i:04}.env").write_text("MAIL_FROM=a@same.dev\n", "utf-8")
    assert harvest(tmp_path, inv(tmp_path), check=lambda: None)[0]["count"] == 2000
    many = tmp_path / "many"
    many.mkdir()
    for i in range(11):
        (many / f"f{i}.env").write_text(f"MAIL_FROM=a@d{i:02}.dev\n", "utf-8")
    assert [d["domain"] for d in harvest(many, inv(many), check=lambda: None)] == [f"d{i:02}.dev" for i in range(10)]
    big = tmp_path / "big"
    big.mkdir()
    (big / "a.env").write_text("X=" + "y" * (4 * 1024 * 1024) + "\n", "utf-8")
    (big / "b.env").write_text("MAIL_FROM=a@late.dev\n", "utf-8")
    assert harvest(big, inv(big), check=lambda: None) == []


def test_a_pathological_line_is_linear(tmp_path):
    (tmp_path / "app.js").write_text("// mail\nconst x = '" + "a@" * 500_000 + "';\n", "utf-8")
    t = time.monotonic()
    harvest(tmp_path, inv(tmp_path), check=lambda: None)
    assert time.monotonic() - t < 1.0


def test_cancel_propagates(tmp_path):
    (tmp_path / ".env").write_text("MAIL_FROM=a@shop.dev\n", "utf-8")
    def stop():
        raise ScanCancelled()
    with pytest.raises(ScanCancelled):
        harvest(tmp_path, inv(tmp_path), check=stop)


def test_the_soft_deadline_returns_what_was_found(tmp_path):
    for i in range(3):
        (tmp_path / f"f{i}.env").write_text(f"MAIL_FROM=a@d{i}.dev\n", "utf-8")
    ticks = iter([0.0, 0.1, 2.6, 2.7, 2.8, 2.9])
    got = harvest(tmp_path, inv(tmp_path), check=lambda: None, clock=lambda: next(ticks, 9.0))
    assert [d["domain"] for d in got] == ["d0.dev"]


def test_the_step_logs_one_event_and_returns_its_key(tmp_path):
    (tmp_path / ".env").write_text("MAIL_FROM=a@shop.dev\n", "utf-8")
    events = FakeEvents()  # in this file: records log(phase, message, *, level="info", pct=None) as (phase, message, level)
    out = harvest_step(PostInventoryContext("s1", tmp_path, inv(tmp_path), lambda: None, events))
    assert out == {"email_domains": [{"domain": "shop.dev", "registrable": "shop.dev", "confidence": "high",
        "evidence": [{"file": ".env", "line": 1, "kind": "key", "key": "MAIL_FROM"}], "count": 1, "providers": []}]}
    assert events.logs == [("inventory", "Found 1 possible sending domain (nothing was looked up)", "info")]
```

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest tests/unit/email/test_harvest.py -q` → FAIL (`ModuleNotFoundError`).
- [ ] **Step 3: Implement `harvest.py`** per Interfaces (compiled patterns at import; the clock is read before each file).
- [ ] **Step 4: Run the tests, then the gates** — PASS; gates clean.
- [ ] **Step 5: Commit** — `git add -f backend/tests/fixtures/projects/mail-vibe` (a global ignore may hide `node_modules/` or `.env*`), check `git ls-files backend/tests/fixtures/projects/mail-vibe | wc -l` prints `10`, then commit `feat(email): harvest candidate sending domains from code and config without lookups`

### Task M6-B10: Request models and the kind's `validate_payload` (no job yet)

**Files:**
- Create: `backend/app/email/api_models.py`, `backend/app/email/kind.py`
- Test: `backend/tests/unit/email/test_kind.py`

**Interfaces:**
- Consumes: foundation `kinds.CreateContext`, `AttestationRecord`, `ScanPlan`; M6-B06 `subject_of` (test only); `attest.check_attestation`; `netpolicy.dns_live_allowed`; `ApiError`; M6-B01 `normalise_domain`, `NameRefused`, `valid_selector`, `RecordType`, `MAX_PASTE_CHARS`; M6-B05 `parse_paste`.
- Produces (`api_models.py`, all `model_config = ConfigDict(extra="forbid")`): `EmailTargetIn(domains: list[StrictStr] = Field(min_length=1, max_length=5), mode: Literal["pasted", "live"], pasted: StrictStr | None = None, declared_absent: dict[StrictStr, list[Literal["spf","dmarc","mx","mta_sts","tls_rpt","bimi"]]] = {}, selectors: list[StrictStr] = Field(default_factory=list, max_length=10), source_scan_id: StrictStr | None = Field(default=None, min_length=1, max_length=64))` (no length limit on `pasted`: `paste_too_large` is checked by hand); `EmailCreateIn(kind: Literal["email"], target: EmailTargetIn, attestation: dict[str, Any])`; `EmailPreviewIn(domains: list[StrictStr] = Field(min_length=1, max_length=5), pasted: StrictStr)`; response models `PreviewRecordOut(type, name, state, source, selector: str | None, raw_preview: str)`, `PreviewDomainOut(domain, records: list[PreviewRecordOut], not_provided: list[str], selectors_from_headers: list[str])`, `EmailPreviewOut(domains, unattributed: int, unrecognised_lines: int, warnings: list[str])`, `EmailLimitsOut(max_domains: int, max_queries: int, wall_s: float, max_paste_chars: int)`, `EmailStatusOut(live_allowed: bool, resolvers: list[str], resolver_error: str | None, limits: EmailLimitsOut)`, `EmailCheckOut(domain, scan_id, status, mode, finished_at: datetime | None, grade: str | None, coverage: str | None, counts: dict[str, int])` (`coverage` = `summary.coverage.email_auth`: `ran`/`partial`/None), `EmailChecksOut(items: list[EmailCheckOut])`.
- Produces (`kind.py`): `STATEMENT_ID = "email-v1"`; `DOMAIN_HINT = "Check the spelling, or paste the records instead"`; `label_for(domains: Sequence[str]) -> str` (`"Email · a.dev"`, `"Email · a.dev +2"`; R94: longer than 120 chars → first 119 chars + `"…"`); `normalise_domains(raw: Sequence[str], *, live: bool) -> list[str]` (de-duplicated, order kept; `NameRefused` → `ApiError(422, "domain_not_allowed", exc.message, DOMAIN_HINT)`); `validate_payload(ctx: CreateContext, body: Mapping[str, Any]) -> ScanPlan` (plain function: the foundation runs it in a thread); `public_target(target: Mapping[str, Any]) -> dict` (`pasted` cut to 2048 chars plus `pasted_chars` = full length; other keys as stored); `result_shape(summary: Mapping[str, Any]) -> dict | None` (`summary.get("email")` when a dict, else None).

`validate_payload` order (contract R60 + spec §10.1, M6 order: attestation first): (1) `att = check_attestation("email", body.get("attestation"))`; (2) `EmailCreateIn.model_validate(body)` (a `ValidationError` propagates; the foundation turns it into the `validation_error` envelope); (3) `len(pasted) > MAX_PASTE_CHARS` → `ApiError(422, "paste_too_large", "The pasted text is longer than 65,536 characters", "Paste only the DNS records, not the whole page")`; (4) `domains = normalise_domains(target.domains, live=mode == "live")`; `declared_absent` keys normalised the same way and each must be in `domains`, `selectors` must pass `valid_selector` (lower-cased) — either failure → `ApiError(422, "validation_error", "Request validation failed", "target.declared_absent: <d> is not one of the domains")` / `("…", "target.selectors: <s> is not a valid DKIM selector")`; (5) `mode == "live"` and not `dns_live_allowed(ctx.app_settings)` → `ApiError(403, "dns_live_disabled", "Live DNS lookups are turned off", "Turn on Allow live DNS lookups in Settings, or paste the records instead")`; (6) pasted mode: `pasted` empty/blank, or `parse_paste(...)` with no records and no headers → `ApiError(422, "paste_empty", "Nothing in the pasted text looks like a DNS record", "Paste the output of nslookup -type=txt, dig TXT or your DNS host's record list.")`; `unattributed` non-empty with ≥ 2 domains → `ApiError(422, "paste_unattributed", "Some records do not say which domain they belong to", "Paste dig or nslookup output, or check one domain at a time.")`. Returns `ScanPlan(mode="email", categories=["email_auth"], target={"label": label_for(domains), "domains": domains, "mode": mode, "pasted": pasted or "", "declared_absent": {...} (pasted mode only, else {}), "selectors": [...], "source_scan_id": ...}, attestation=AttestationRecord(",".join(domains), None, None, att.text_version))`. It writes nothing.

- [ ] **Step 1: Write the failing tests** (`test_kind.py`)

```python
ATT = {"owned": True, "text_version": "email-v1"}


def ctx(settings, sf, **app):
    return CreateContext(sf, settings, {**read_settings(sf), **app})


def body(**target):
    return {"kind": "email", "target": {"domains": ["shop.dev"], "mode": "pasted", "pasted": "v=spf1 +all", **target}, "attestation": ATT}


def err(fn):
    with pytest.raises(ApiError) as exc:
        fn()
    return exc.value.status, exc.value.code


def test_a_pasted_check_plans_one_scan(settings, session_factory):
    plan = validate_payload(ctx(settings, session_factory), body(source_scan_id="01JC"))
    assert (plan.mode, plan.categories) == ("email", ["email_auth"])
    assert plan.target == {"label": "Email · shop.dev", "domains": ["shop.dev"], "mode": "pasted", "pasted": "v=spf1 +all",
                           "declared_absent": {}, "selectors": [], "source_scan_id": "01JC"}
    assert plan.attestation == AttestationRecord("shop.dev", None, None, "email-v1")


def test_idn_domain_is_stored_as_its_a_label(settings, session_factory):
    plan = validate_payload(ctx(settings, session_factory), body(domains=["Bücher.de", "bücher.de", "b.dev", "c.dev"]))
    assert plan.target["domains"] == ["xn--bcher-kva.de", "b.dev", "c.dev"] and plan.target["label"] == "Email · xn--bcher-kva.de +2"


def test_check_order_and_codes(settings, session_factory):
    c = ctx(settings, session_factory)
    assert err(lambda: validate_payload(c, {**body(), "attestation": None})) == (422, "attestation_required")
    assert err(lambda: validate_payload(c, {**body(), "attestation": {**ATT, "text_version": "email-v0"}})) == (409, "attestation_outdated")
    with pytest.raises(ValidationError):
        validate_payload(c, body(mode="dns"))
    assert err(lambda: validate_payload(c, body(pasted="x" * 65_537, domains=["shop.local"]))) == (422, "paste_too_large")
    assert err(lambda: validate_payload(c, body(domains=["shop.local"], mode="live"))) == (422, "domain_not_allowed")
    assert err(lambda: validate_payload(c, body(mode="live"))) == (403, "dns_live_disabled")
    assert err(lambda: validate_payload(c, body(pasted="hello"))) == (422, "paste_empty")
    assert err(lambda: validate_payload(c, body(pasted="  "))) == (422, "paste_empty")
    assert err(lambda: validate_payload(c, body(domains=["a.dev", "b.dev"]))) == (422, "paste_unattributed")
    assert err(lambda: validate_payload(c, body(declared_absent={"other.dev": ["dmarc"]}))) == (422, "validation_error")
    assert err(lambda: validate_payload(c, body(selectors=["a_b"]))) == (422, "validation_error")


def test_live_mode_with_the_opt_in(settings, session_factory):
    plan = validate_payload(ctx(settings, session_factory, allow_dns_live=True),
                            body(mode="live", pasted=None, selectors=["S1"], declared_absent={"shop.dev": ["dmarc"]}))
    assert (plan.target["mode"], plan.target["selectors"], plan.target["declared_absent"]) == ("live", ["s1"], {})
    with pytest.raises(ApiError) as exc:
        validate_payload(ctx(settings, session_factory, allow_dns_live=True), body(mode="live", domains=["example.com"]))
    assert exc.value.message == "example.com is a private name, so it cannot be looked up"


def test_example_com_is_fine_when_pasted(settings, session_factory):
    assert validate_payload(ctx(settings, session_factory), body(domains=["example.com"])).target["domains"] == ["example.com"]


LONG = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])  # 253 chars


def test_a_253_char_domain_fits_the_label_and_subject_caps(settings, session_factory):
    assert len(LONG) == 253
    plan = validate_payload(ctx(settings, session_factory), body(domains=[LONG]))
    assert len(plan.target["label"]) == 120 and plan.target["label"].endswith("…")
    issue = Issue("spf.include_unverified", LONG, "spf", LONG, {"target": "_spf." + LONG, "value": "not pasted"}, "")
    subject = subject_of(issue)
    full = f"{LONG}#_spf.{LONG}"
    assert len(subject) == 300 and subject == full[:283] + "~" + hashlib.sha1(full.encode()).hexdigest()[:16]
    assert subject_of(Issue("spf.missing", "shop.dev", "spf", "shop.dev", {}, "")) == "shop.dev"


def test_public_target_and_result_shape():
    t = public_target({"label": "Email · a.dev", "domains": ["a.dev"], "pasted": "x" * 3000})
    assert len(t["pasted"]) == 2048 and t["pasted_chars"] == 3000
    assert result_shape({"email": {"mode": "pasted"}}) == {"mode": "pasted"} and result_shape({"email": []}) is None
```

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest tests/unit/email/test_kind.py -q` → FAIL (`ModuleNotFoundError`).
- [ ] **Step 3: Implement `api_models.py` and `kind.py`** per Interfaces.
- [ ] **Step 4: Run the tests, then the gates** — PASS; gates clean.
- [ ] **Step 5: Commit** — `feat(email): email scan request models and payload validation`

### Task M6-B11: The `email_scan` job, triage carry-over and the plugin

**Files:**
- Create: `backend/app/email/job.py`, `backend/app/email/plugin.py`
- Test: `backend/tests/integration/test_email_api.py`

**Interfaces:**
- Consumes: M6-B05 `parse_paste`; M6-B04 `parse_headers`, `header_selectors`; M6-B07 `evaluate_domain`, `drafts_for`, `coverage_for`, `any_evaluated`, `email_block`; `scoring.grade_for`; M6-B08 `run_live`, `discover_resolvers`, `NoResolver`, `NO_RESOLVER_TEXT`, `NO_RESOLVER_HINT`, `OptIn`, `Resolver`; M6-B09 `harvest_step`; M6-B10 `validate_payload`, `public_target`, `result_shape`; foundation `kinds.register_scan_kind`, `hooks.register_post_inventory`, `hooks.JobContext`, `store.persist_subject_drafts`, `ScanEvents` (`log`, `progress`, `band`, `findings`, `diagnostic`, `done`), `scoring.compute_summary`, `carry_forward.match_previous`, `statuses.CARRY_STATUSES`, `ScanCancelled`, `read_settings`, `netpolicy.dns_live_allowed`; models `Scan`, `Finding`, `ScanEvent`, `utcnow`.
- Produces (`job.py`): `BANDS = {"parse": (0, 10), "dns": (10, 85), "evaluate": (85, 92), "summary": (92, 99)}`; `LIVE_OFF_TEXT = "Live DNS lookups are turned off"`; `LIVE_OFF_HINT = "Turn on Allow live DNS lookups in Settings, or paste the records instead"`; `async run_email_scan(key: str, ctx: JobContext) -> None`; `carry_triage(sf, scan_id: str, domains: Sequence[str]) -> int` (rows whose status was copied); `done_message(n_domains: int, counts: Mapping[str, int]) -> str` (`"Checked 1 domain: no issues"`, `"Checked 2 domains: 1 critical, 2 high"` — severities in `SEVERITY_ORDER`, zeros left out).
- Produces (`plugin.py`): `register() -> None` (Plan decision 1; idempotent).

Job (spec §9, R86): (1) in a thread, `UPDATE scans SET status='running', phase='parse', started_at=now WHERE id=:key AND status='queued'`; no row updated → return. (2) `events = ScanEvents(sf, key)`; read `target_json`. Pasted: `parse_paste(target.pasted, domains, declared_absent=…)`; plain events `"Reading the pasted records: found SPF, DMARC and 1 DKIM selector for shop.dev"` and `"Not pasted: MX, MTA-STS, TLS-RPT, BIMI"` per domain. Live: `dns_live_allowed(read_settings(sf))` false → finish `failed` with `LIVE_OFF_TEXT` and an error event `f"{LIVE_OFF_TEXT}. {LIVE_OFF_HINT}"`, no packet; `discover_resolvers(ctx.settings)` raising `NoResolver` → `failed` with `NO_RESOLVER_TEXT` / `NO_RESOLVER_HINT`; header selectors from `parse_headers(target.pasted)` when pasted is non-empty (records in it ignored with the warn event `"Live mode reads only message headers from the pasted text; the records in it were ignored"` when `parse_paste` found any). (3) Live only: per domain one plain event `"Looking up DNS records for shop.dev via 192.168.1.1"` with `phase="dns"` (so `log_egress` rows inherit phase `dns`), then `run_live(...)` with `opt_in=OptIn(sf)`, `progress` mapped onto the `dns` band; `events.diagnostic("dns", result.diagnostic(resolvers))`. (4) `evaluate`: one `evaluate_domain` per domain (live: `selectors_tried`/`wildcard` from the live result); every `errors` line → warn event; drafts → `persist_subject_drafts(sf, key, drafts, check=check)`; `events.findings(result.inserted)`; `carry_triage(sf, key, domains)`. (5) `summary`: rows = the scan's findings; `summary = compute_summary(rows, coverage, {"scanner_errors": [], "scanner": {}})`, then `summary["coverage_reasons"] = reasons`; R102: when `any_evaluated(results)`, `summary["incomplete"] = False` and `summary["grade"] = grade_for(summary["risk"])` (partial coverage changes the coverage copy and confidence, never the grade; with nothing evaluated the grade stays withheld), `summary["email"] = email_block(mode, results, finding_ids, dns)` where `finding_ids` maps `(rule_id, evidence["subject"])` → id from the stored rows and `dns = live.dns_block(...)` or None; one commit of `summary_json` (with `dns_problem = live.stopped is not None or live.capped`). (6) `events.done(done_message(...))`. `check()` raises `ScanCancelled` when `ctx.cancel.is_set()`; it runs between steps, every 50 records and inside persistence. `ScanCancelled` anywhere → one transaction: findings deleted, `status="cancelled"`, `finished_at`, plain warn event `"Cancelled by user"`. Other exceptions propagate (Plan decision 6). DB work runs in `asyncio.to_thread`. Plain events ≤ 30.

`carry_triage`: for each domain, the latest other scan with `kind == "email"`, `status == "done"` and the domain in `target_json.domains` (`json_each`), older than this scan; `match_previous(old_rows, new_rows)` over `source_tool == "email"` rows; a new row whose old match has a status in `CARRY_STATUSES` gets that `status` and `status_changed_at` (R46); code-scan rows are never read or written.

- [ ] **Step 1: Write the failing integration tests** (`test_email_api.py`; real app, real runner)

```python
from tests.fakes.dns_server import FakeDns, answer, delay, fake_dns  # noqa: F401

ATT = {"owned": True, "text_version": "email-v1"}


def start(client, *, domains=("shop.dev",), mode="pasted", pasted="v=spf1 +all", **target):
    body = {"kind": "email", "target": {"domains": list(domains), "mode": mode, "pasted": pasted, **target}, "attestation": ATT}
    return client.post("/api/scans", json=body)


def test_a_pasted_plus_all_is_one_critical_finding(client):
    r = start(client)
    assert r.status_code == 202
    scan = wait_for_scan(client, r.json()["scan_id"])
    assert (scan["status"], scan["kind"], scan["mode"], scan["display_name"]) == ("done", "email", "email", "Email · shop.dev")
    assert scan["coverage"] == {"email_auth": "partial"} and scan["summary"]["coverage_reasons"] == {"email_auth": "records_not_provided"}
    assert (scan["summary"]["incomplete"], scan["summary"]["risk"], scan["summary"]["grade"]) == (False, 10.0, "B")  # R102
    assert scan["email"]["mode"] == "pasted" and scan["email"]["domains"][0]["not_checked"] == ["dmarc", "dkim", "mx", "mta_sts", "tls_rpt", "bimi"]
    items = client.get(f"/api/scans/{scan['id']}/findings").json()["items"]
    assert [(f["rule_id"], f["severity"], f["source_tool"], f["file"]) for f in items] == [
        ("vibescan.email.spf.all_pass", "critical", "email", None)]
    assert scan["email"]["domains"][0]["records"][0]["finding_ids"] == [items[0]["id"]]
    assert items[0]["remediation"].startswith("The SPF record of shop.dev ends in +all")
    assert scan["events"][-1]["message"] == "Checked 1 domain: 1 critical"


def test_live_with_the_opt_in_off_is_refused_and_sends_nothing(fake_dns, client):
    r = start(client, mode="live", pasted=None)
    assert r.status_code == 403 and r.json()["error"]["code"] == "dns_live_disabled" and fake_dns.seen == []


def test_live_check_against_the_fake_resolver(fake_dns, client):
    fake_dns.zone.update({("shop.dev", "TXT"): answer("v=spf1 -all"), ("_dmarc.shop.dev", "TXT"): answer("v=DMARC1; p=none; rua=mailto:d@shop.dev")})
    client.patch("/api/settings", json={"allow_dns_live": True})
    scan = wait_for_scan(client, start(client, mode="live", pasted=None).json()["scan_id"])
    assert scan["status"] == "done" and scan["email"]["dns"]["queries"] == len(fake_dns.seen)
    egress = [e for e in scan["events"] if e["type"] == "egress"]
    assert egress and all(e["phase"] == "dns" for e in egress)
    diag = client.get(f"/api/scans/{scan['id']}/diagnostics").json()["extra"]["dns"]
    assert diag["resolvers"] == [fake_dns.address] and len(diag["queries"]) == len(fake_dns.seen)
    rules = {f["rule_id"] for f in client.get(f"/api/scans/{scan['id']}/findings").json()["items"]}
    assert {"vibescan.email.dmarc.p_none", "vibescan.email.dkim.none_found"} <= rules
```

Also in `test_email_api.py`, each with the assertion named:
- `test_attestation_missing_or_unticked` — `attestation` absent → `422 attestation_required`; no scan row.
- `test_a_private_name_live_is_not_allowed` — `allow_dns_live` on, `example.local` live → `422 domain_not_allowed`, message `"example.local is a private name, so it cannot be looked up"`.
- `test_two_domains_with_bare_values_are_unattributed` — `domains=("a.dev", "b.dev")`, `pasted="v=spf1 -all"` → `422 paste_unattributed`.
- `test_a_queued_email_scan_cancels_at_once` — a code scan blocked by a monkeypatched slow `run_scan` (the M2/M4 pattern in `test_scan_kinds_api.py`), then an email scan queued behind it; `POST /api/scans/<email>/cancel` → 202, status `cancelled` at once; after the code scan finishes, the email row is still `cancelled` with no findings.
- `test_cancel_during_live_lookups` — `allow_dns_live` on, apex `delay(5, …)`; cancel once the scan is `running` → `cancelled` within 2 s, zero findings, a `"Cancelled by user"` event.
- `test_the_opt_in_turned_off_before_the_job_starts_fails_the_scan` — while a slow code scan holds the worker, create a live email scan with the setting on, then `PATCH {"allow_dns_live": false}` → the email scan ends `failed`, `error == "Live DNS lookups are turned off"`, `fake_dns.seen == []`.
- `test_delete_removes_findings_events_and_the_attestation` — `DELETE /api/scans/{id}` → 204; `Finding`, `ScanEvent`, `Attestation` rows for it: 0.
- `test_email_scans_do_not_move_dashboard_numbers` — `GET /api/stats/overview` before and after a done email scan with a critical finding: equal; `GET /api/projects` unchanged.
- `test_triage_carries_over_between_checks_of_the_same_domain` — first check: `PATCH /api/findings/{id}` `{"status": "accepted_risk"}`; second identical check → its `spf.all_pass` row is `accepted_risk`; a `false_positive` on a code-scan row of another scan is untouched.
- `test_ai_rerun_is_unsupported` — `POST /api/scans/{id}/ai-rerun` `{}` → `422 unsupported_mode`.
- `test_restart_fails_a_running_email_scan` — seed `kind="email"`, `status="running"`; `JobRunner(...).mark_interrupted()` → `failed`.
- `test_the_plugin_registers_the_kind_and_the_step` — after app start: `kinds.scan_kind("email").job_kind == "email_scan"`, `hooks.owns_scan("email_scan")`, `"email_domains" in hooks.post_inventory_steps()`.
- `test_a_crashing_job_is_failed_by_the_runner` — monkeypatch `job.evaluate_domain` to raise `RuntimeError` → `failed`, `error == "The scan stopped unexpectedly."`, no findings.
- `test_a_paste_with_only_headers_stays_ungraded` — pasted text = a header block only → `done`, `summary.incomplete is True`, `summary.grade is None` (R102: nothing evaluated).
- `test_header_selectors_feed_live_mode` — live with `pasted` = a header block signed `s=s9` → the fake saw `TXT s9._domainkey.shop.dev` before any common selector.

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest tests/integration/test_email_api.py -q` → FAIL (`422 unknown_scan_kind`: nothing registers `email`).
- [ ] **Step 3: Implement `job.py` and `plugin.py`** per Interfaces.
- [ ] **Step 4: Run the email tests 3× (timing), the whole suite, then the gates** — `cd backend && for i in 1 2 3; do uv run pytest tests/integration/test_email_api.py -q || break; done` → PASS each time; the gates clean (every existing test unchanged).
- [ ] **Step 5: Commit** — `feat(email): email_scan job with triage carry-over, registered as the email kind`
- [ ] **Step 6: One mid-lane Windows check** (after this task merges into `feat/m6-lane`; ≈ 20 billable minutes)

```bash
git remote get-url origin   # must be https://github.com/muhammadumer-waheed/vibescan.git
git push origin feat/m6-lane
gh workflow run ci.yml --ref feat/m6-lane -f scope=backend
gh run watch "$(gh run list --workflow ci.yml --branch feat/m6-lane --limit 1 --json databaseId -q '.[0].databaseId')" --exit-status
```
Expected: `backend (ubuntu-latest)` and `backend (windows-latest)` green, incl. `test_email_fake_dns.py`, `test_live.py` and `test_email_api.py`. A Windows-only failure is fixed in a `fix(email): …` commit on a task branch and verified by the next lane-end run, not by another dispatch.

### Task M6-B12: `/api/email/status`, `/api/email/preview`, `/api/email/checks`

**Files:**
- Create: `backend/app/api/email.py`
- Test: `backend/tests/integration/test_email_endpoints.py`

**Interfaces:**
- Consumes: M6-B10 response models, `normalise_domains`; M6-B11's registered `email` kind (the checks test runs a real pasted check, R102); `tests.helpers.wait_for_scan`; M6-B05 `parse_paste`; M6-B08 `discover_resolvers`, `NoResolver`, `NO_RESOLVER_TEXT`; M6-B01 `RECORD_TYPES`, `MAX_PASTE_CHARS`, `normalise_domain`, `NameRefused`; `netpolicy.dns_live_allowed`, `EMAIL_CAPS`; `api.deps.SessionFactoryDep`, `SettingsDep`; `read_settings`; `ApiError`. Loaded by the foundation's `OPTIONAL_ROUTER_MODULES` entry `"app.api.email"` (no edit to `main.py`).
- Produces: `router = APIRouter(prefix="/api/email", tags=["email"])`; `RESOLVER_CACHE_S = 30.0`; `reset_resolver_cache() -> None` (tests); routes:
  - `GET /status` → `EmailStatusOut`: `live_allowed = dns_live_allowed(read_settings(sf))`; when allowed, `resolvers = [r.label for r in discover_resolvers(settings)]` cached `RESOLVER_CACHE_S` (reads local configuration only, sends nothing), `NoResolver` → `resolvers=[]`, `resolver_error=NO_RESOLVER_TEXT`; when not allowed `resolvers=[]`, `resolver_error=None`; `limits={max_domains: 5, max_queries: 120, wall_s: 60.0, max_paste_chars: 65536}` from `EMAIL_CAPS` and `MAX_PASTE_CHARS`.
  - `POST /preview` (`EmailPreviewIn`; no DB write, no socket) → `EmailPreviewOut`: domains via `normalise_domains(..., live=False)` (`422 domain_not_allowed`), `len(pasted) > MAX_PASTE_CHARS` → `422 paste_too_large` (checked first), `parse_paste`; per domain its records in result order with `raw_preview` = first 160 chars of the first value (cleaned), `not_provided` = types of `("spf", "dmarc", "dkim", "mx", "mta_sts", "tls_rpt", "bimi")` without a record for that domain, `selectors_from_headers = header_selectors(headers, d)`; `unattributed = len(result.unattributed)`, `unrecognised_lines`, `warnings`.
  - `GET /checks?domain=a.dev&domain=b.dev` (1..10 values, else `422 validation_error` with hint `"query.domain: give 1 to 10 domains"`; each through `normalise_domain(live=False)`, invalid ones skipped) → `EmailChecksOut`: per domain the newest `kind = 'email'` scan whose `target_json` `$.domains` contains it (`json_each`), any status; `grade` (computed by the job, R102), `coverage` and `counts` (`by_severity`, all five keys, zeros included) from `summary_json` (empty/None for unfinished scans); domains without a check are left out; order = request order.

- [ ] **Step 1: Write the failing tests** (`test_email_endpoints.py`)

```python
from tests.fakes.dns_server import fake_dns  # noqa: F401


def test_status_with_the_opt_in_off_reads_nothing(client, monkeypatch):
    monkeypatch.setattr(email_api, "discover_resolvers", lambda s: pytest.fail("must not read resolvers"))
    assert client.get("/api/email/status").json() == {
        "live_allowed": False, "resolvers": [], "resolver_error": None,
        "limits": {"max_domains": 5, "max_queries": 120, "wall_s": 60.0, "max_paste_chars": 65536}}


def test_status_with_the_opt_in_on_names_the_resolver(fake_dns, client):
    email_api.reset_resolver_cache()
    client.patch("/api/settings", json={"allow_dns_live": True})
    body = client.get("/api/email/status").json()
    assert body["live_allowed"] is True and body["resolvers"] == [fake_dns.address] and fake_dns.seen == []


def test_status_reports_a_missing_resolver(client, monkeypatch):
    email_api.reset_resolver_cache()
    monkeypatch.setattr(email_api, "discover_resolvers", lambda s: (_ for _ in ()).throw(NoResolver()))
    client.patch("/api/settings", json={"allow_dns_live": True})
    assert client.get("/api/email/status").json()["resolver_error"] == "VibeScan could not find this PC's DNS resolver"


def test_preview_shapes(client):
    text = (PASTE / "dig_answer.txt").read_text("utf-8") + "\nDKIM-Signature: v=1; a=rsa-sha256; d=shop.dev; s=s1; b=x\n"
    body = client.post("/api/email/preview", json={"domains": ["shop.dev"], "pasted": text}).json()
    [d] = body["domains"]
    assert [(r["type"], r["state"], r["source"]) for r in d["records"]] == [
        ("spf", "found", "dig"), ("dmarc", "found", "dig"), ("spf", "found", "dig"), ("mx", "found", "dig")]
    assert d["records"][0]["raw_preview"] == "v=spf1 include:_spf.google.com ~all"
    assert d["not_provided"] == ["dkim", "mta_sts", "tls_rpt", "bimi"] and d["selectors_from_headers"] == ["s1"]
    assert (body["unattributed"], body["warnings"]) == (0, [])


def test_preview_errors(client):
    assert client.post("/api/email/preview", json={"domains": ["shop.dev"], "pasted": "x" * 65_537}).json()["error"]["code"] == "paste_too_large"
    assert client.post("/api/email/preview", json={"domains": ["a b"], "pasted": "v=spf1 -all"}).json()["error"]["code"] == "domain_not_allowed"
    assert client.post("/api/email/preview", json={"domains": [], "pasted": "x"}).status_code == 422
    r = client.post("/api/email/preview", json={"domains": ["shop.dev"], "pasted": "v=spf1 -all"}, headers={"X-VibeScan": ""})
    assert r.status_code == 403  # the existing POST header rule still applies


def test_checks_return_the_latest_email_scan_per_domain(client, session_factory):
    old = seed_scan(session_factory, None, kind="email", target={"label": "Email · shop.dev", "domains": ["shop.dev"]},
                    created_at=datetime(2026, 11, 1, tzinfo=UTC))
    seed_scan(session_factory, None)  # a code scan never matches
    body = {"kind": "email", "attestation": {"owned": True, "text_version": "email-v1"},
            "target": {"domains": ["b.dev", "shop.dev"], "mode": "pasted",
                       "pasted": 'shop.dev. IN TXT "v=spf1 +all"\nb.dev. IN TXT "v=spf1 -all"'}}
    new = wait_for_scan(client, client.post("/api/scans", json=body).json()["scan_id"])["id"]  # real job: computed grade
    items = client.get("/api/email/checks", params=[("domain", "shop.dev"), ("domain", "none.dev"), ("domain", "B.dev")]).json()["items"]
    assert [(i["domain"], i["scan_id"]) for i in items] == [("shop.dev", new), ("b.dev", new)] and old != new
    assert (items[0]["grade"], items[0]["coverage"]) == ("B", "partial")  # R102: one critical → risk 10 → B, partial not withheld
    assert items[0]["counts"] == {"critical": 1, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert client.get("/api/email/checks").status_code == 422
    assert client.get("/api/email/checks", params=[("domain", f"d{i}.dev") for i in range(11)]).status_code == 422
```

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest tests/integration/test_email_endpoints.py -q` → FAIL (404 on `/api/email/status`).
- [ ] **Step 3: Implement `app/api/email.py`** per Interfaces (`discover_resolvers` imported into the module namespace so tests can monkeypatch `email_api.discover_resolvers`; DB work in `asyncio.to_thread`).
- [ ] **Step 4: Run the tests, then the gates** — PASS; gates clean.
- [ ] **Step 5: Commit** — `feat(api): email status, paste preview and latest-check endpoints`

### Task M6-B13: Harvesting inside a real code scan, the dnspython guard and the egress smoke block

**Files:**
- Modify: `scripts/smoke_test.py` (R91: append `UdpSink` and `run_email_smoke` and register them in the pre-seeded `EXTRA_SMOKES`; no argparse, `main()` or `smoke_gate` edits)
- Test: `backend/tests/integration/test_email_harvest_scan.py`, `backend/tests/unit/email/test_dns_usage.py`, `backend/tests/unit/email/test_smoke_email.py`

**Interfaces:**
- Consumes: M6-B09 fixture `mail-vibe` and `EXPECTED.json`; M6-B11 `plugin.register`; `tests.helpers.zip_project`, `wait_for_scan`; `scripts/smoke_test.py` `SmokeFailure`, `request`, and the pre-lane `EXTRA_SMOKES` registry with its `--email` / `--check-egress` flow (R91; use the entry shape and sink hook it defines, by its names).
- Produces (`scripts/smoke_test.py`, stdlib only): `DNS_RESOLVER_ENV = "VIBESCAN_DNS_RESOLVER_FOR_TESTS"`; `class UdpSink` — context manager binding UDP **and** TCP on one `127.0.0.1` port, `.address` (`"127.0.0.1:<port>"`), `.datagrams: int`, `.connections: int` (thread-safe counters; it never answers); `run_email_smoke(base: str, timeout_s: float) -> None` (raises `SmokeFailure("email", reason)`): `POST /api/scans` `{"kind": "email", "target": {"domains": ["shop.dev"], "mode": "pasted", "pasted": "v=spf1 +all"}, "attestation": {"owned": true, "text_version": "email-v1"}}` → 202, poll until `done`, exactly one finding with `rule_id == "vibescan.email.spf.all_pass"` and `severity == "critical"`; then the same body with `"mode": "live"` → `403` with code `dns_live_disabled`; prints `EMAIL OK`. Registration: `EXTRA_SMOKES["email"]` names `run_email_smoke` and `UdpSink` as its egress sink; the pre-seeded flow runs it for `--email` (implied by `--check-egress`), passes `{DNS_RESOLVER_ENV: sink.address}` to the backend and fails the egress check unless `datagrams == connections == 0`.

- [ ] **Step 1: Write the failing tests**

`test_email_harvest_scan.py` (real app, runner and pipeline; the plugin is loaded by app start-up):

```python
MAIL_VIBE = Path(__file__).parents[1] / "fixtures" / "projects" / "mail-vibe"


def scan_of(client, tmp_path):
    archive = zip_project(tmp_path, MAIL_VIBE)
    with archive.open("rb") as fh:
        upload = client.post("/api/uploads", files={"file": ("mail-vibe.zip", fh, "application/zip")}).json()["id"]
    return wait_for_scan(client, client.post("/api/scans", json={"upload_id": upload, "mode": "full"}).json()["scan_id"])


def test_a_code_scan_lists_its_sending_domains_and_looks_nothing_up(client, tmp_path):
    scan = scan_of(client, tmp_path)
    assert scan["status"] == "done" and scan["kind"] == "code"
    assert scan["summary"]["email_domains"] == json.loads((MAIL_VIBE / "EXPECTED.json").read_text("utf-8"))
    assert scan["coverage"]["email_auth"] == "n/a"
    assert any(e["message"] == "Found 2 possible sending domains (nothing was looked up)" for e in scan["events"])
    assert not [e for e in scan["events"] if e["type"] == "egress"]
    diag = client.get(f"/api/scans/{scan['id']}/diagnostics").json()["extra"]["inventory_steps"]["email_domains"]
    assert diag["status"] == "ok"


def test_a_failing_harvest_does_not_fail_the_scan(client, tmp_path, monkeypatch):
    monkeypatch.setattr(harvest_mod, "harvest", lambda *a, **k: 1 / 0)
    scan = scan_of(client, tmp_path)
    assert scan["status"] == "done" and "email_domains" not in scan["summary"]
    assert any(e["level"] == "warn" and e["message"].startswith("email_domains failed: ZeroDivisionError") for e in scan["events"])
```

(`harvest_step` calls `harvest` through the module attribute so the monkeypatch reaches it; `coverage_reasons.email_auth` stays `not_applicable`.)

`test_dns_usage.py` (spec §14.1, Global Constraints):

```python
FORBIDDEN = ("dns.resolver.resolve", "resolve_address", ".query(", "dns.query.", "dns.zone", "dns.xfr",
             "socket.", "getaddrinfo", "import socket", "cryptography")
APP_EMAIL = Path(__file__).resolve().parents[3] / "app" / "email"


def test_app_email_uses_only_the_allowed_dnspython_calls():
    bad = [f"{p.name}: {word}" for p in sorted(APP_EMAIL.rglob("*.py"))
           for word in FORBIDDEN if word in p.read_text("utf-8")]
    assert bad == []
    live = (APP_EMAIL / "live.py").read_text("utf-8")
    assert live.count("Resolver(configure=True)") == 1 and "dns.asyncquery.udp" in live and "dns.asyncquery.tcp" in live


def test_harvest_provider_names_match_the_selector_table():
    assert {name for _, name in harvest.PROVIDER_HINTS} == set(selectors.PROVIDER_SELECTORS)
```

`test_smoke_email.py` (imports `scripts/smoke_test.py` the way `tests/unit/test_smoke_test_script.py` does):

```python
def test_the_udp_sink_counts_datagrams_and_connections():
    with smoke.UdpSink() as sink:
        host, port = sink.address.split(":")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            u.sendto(b"x", (host, int(port)))
        socket.create_connection((host, int(port)), timeout=1).close()
        deadline = time.monotonic() + 2
        while (sink.datagrams, sink.connections) != (1, 1) and time.monotonic() < deadline:
            time.sleep(0.02)
    assert (sink.datagrams, sink.connections) == (1, 1)


def test_the_email_smoke_is_registered_with_its_sink():
    entry = smoke.EXTRA_SMOKES["email"]
    assert (entry.run, entry.sink) == (smoke.run_email_smoke, smoke.UdpSink)
    assert smoke.DNS_RESOLVER_ENV == "VIBESCAN_DNS_RESOLVER_FOR_TESTS"
```

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest tests/integration/test_email_harvest_scan.py tests/unit/email/test_dns_usage.py tests/unit/email/test_smoke_email.py -q` → FAIL (`AttributeError: module 'smoke_test' has no attribute 'UdpSink'`; the harvest test fails until the fixture zip is scanned with the plugin loaded — it should already pass after B11; if it does, keep it as the regression test).
- [ ] **Step 3: Implement `UdpSink` and `run_email_smoke` and register them** per Interfaces (stdlib `socketserver`; daemon threads; `UdpSink.__exit__` closes both sockets). The entry is assumed to expose `.run` and `.sink`; where the pre-lane Interfaces block names them differently, its names win and the test uses them.
- [ ] **Step 4: Run the tests, the gates, and the real egress smoke once on the dev Mac**

Run: `cd backend && uv run pytest -q && uv run ruff check . && uv run ruff check ../scripts && uv run ruff format --check . && cd .. && backend/.venv/bin/python -I scripts/smoke_test.py --check-egress`
Expected: tests and gates clean; the smoke prints `SMOKE OK`, `EMAIL OK`, `EGRESS OK (0 connections)` and exits 0.
- [ ] **Step 5: Commit** — `test(email): harvesting in a real code scan, dnspython usage guard and the email egress smoke`

### Task M6-F01: Email models, API calls and copy (frontend core)

CI only: one push with tests and code (`feat/m6-lane-M6-F01`), at most two fix pushes.

**Files:**
- Create: `frontend/lib/features/email/email_models.dart`, `frontend/lib/features/email/email_api.dart`, `frontend/lib/features/email/email_copy.dart`
- Test: `frontend/test/features/email/email_models_test.dart`, `frontend/test/features/email/email_api_test.dart`, `frontend/test/features/email/email_copy_test.dart`

**Interfaces:**
- Consumes: `ApiClient.requestJson`, `ApiClient.createKindScan`, `ApiException`; `escapeControlChars`; `ScanSummary`, `RiskSummary.raw`; harness `recordingClient`, `apiWith`.
- Produces (`email_models.dart`; lenient like `core/models.dart`: unknown keys ignored, wrong types → defaults, every string through `escapeControlChars`):
  - `EmailTerm {text, meaning, int? lookups, String? rule}`; `EmailRecord {type, name, state, source, String? selector, String? note, raw, Map<String, Object?> facts, List<EmailTerm> terms, List<int> findingIds}`; `EmailMessageFacts {String? from, List<({String method, String result})> results}`; `EmailDomainBlock {domain, orgDomain, List<EmailRecord> records, List<String> notChecked, int selectorsTried, String? selectorsNote, EmailMessageFacts? message}`; `EmailDnsFacts {List<String> resolvers, int queries, bool capped, double wallS}`; `EmailBlock {mode, List<EmailDomainBlock> domains, EmailDnsFacts? dns}` with `static EmailBlock? tryParse(Object? json)`.
  - `HarvestEvidence {file, int line, kind, String? key}`; `HarvestedDomain {domain, registrable, confidence, List<HarvestEvidence> evidence, int count, List<String> providers}`; `List<HarvestedDomain>? harvestedDomains(ScanSummary scan)` (null when `summary.raw` lacks `email_domains` or it is not a list).
  - `PreviewRecord {type, name, state, source, String? selector, rawPreview}`; `PreviewDomain {domain, List<PreviewRecord> records, List<String> notProvided, List<String> selectorsFromHeaders}`; `EmailPreview {List<PreviewDomain> domains, int unattributed, int unrecognisedLines, List<String> warnings}`.
  - `EmailLimits {maxDomains, maxQueries, double wallS, maxPasteChars}`; `EmailStatus {bool liveAllowed, List<String> resolvers, String? resolverError, EmailLimits limits}`.
  - `EmailCheck {domain, scanId, status, mode, DateTime? finishedAt, String? grade, String? coverage, Map<String, int> counts}`.
  - `DnsQueryRow {qname, qtype, transport, resolver, rcode, int answers, int ms, outcome}`.
  - `EmailTargetDraft {List<String> domains, String mode, String pasted, Map<String, List<String>> declaredAbsent, List<String> selectors, String? sourceScanId}` with `Map<String, Object?> toJson()` (`pasted` and `declared_absent` only in pasted mode).
- Produces (`email_api.dart`): `extension EmailApi on ApiClient` — `Future<EmailStatus> emailStatus()` (`GET /api/email/status`), `Future<EmailPreview> emailPreview(List<String> domains, String pasted)` (`POST /api/email/preview`), `Future<List<EmailCheck>> emailChecks(List<String> domains)` (`GET /api/email/checks` with repeated `domain` — built as `Uri(queryParameters: {'domain': domains})` and passed through `requestJson`'s path, since `query` is a `Map<String, String>`), `Future<String> startEmailCheck(EmailTargetDraft target, AttestationValue att)` (`createKindScan({'kind': 'email', 'target': target.toJson(), 'attestation': att.toJson()})`), `Future<List<DnsQueryRow>> dnsQueries(String scanId)` (`GET /api/scans/{id}/diagnostics` → `extra.dns.queries`, `[]` when absent). A non-map body → `ApiException(200, 'bad_response', …)` as in `ai_api.dart`.
- Produces (`email_copy.dart`, exact strings from spec §10.4/§11): `String? emailCoverageCopy(String code)` (`records_not_provided` → "some records were not pasted, so they were not checked", `dns_incomplete` → "some DNS lookups did not finish", else null); `recordTypeLabel` (spf "SPF", dmarc "DMARC", dkim "DKIM", mx "MX", mta_sts "MTA-STS", mta_sts_policy "MTA-STS policy", tls_rpt "TLS-RPT", bimi "BIMI"); `recordStateLabel` (found "Found", missing "Missing", not_provided "Not checked", lookup_failed "Lookup failed", unverified "Unverified", truncated "Cut off", refused "Not looked up"); `previewStateLabel` (found "Found", missing "Missing", not_provided "Not pasted", truncated "Cut off", lookup_failed "Lookup failed"); `sourceLabel(String source, {int? ms})` ("from dig", "from nslookup", "from PowerShell", "pasted", "from the message headers", "you said there is none", "live, 23 ms"); `notCheckedLine(List<String> types)` → "Not checked: MX, MTA-STS, TLS-RPT, BIMI were not pasted" ("was" for one type); `dnsIncompleteLine(int timedOut)` → "Some DNS lookups did not finish (2 timed out)" (no parenthesis when 0); `kNoIssuesChecked = 'No issues in what was checked'`; `kDomainsHelper = 'The domain your app sends mail from, e.g. example.com'`; `kLiveOff = 'Live lookups are off. Turn on Allow live DNS lookups in Settings to use them.'`; `liveOnLine(String resolver)` → "Looks up SPF, DKIM and DMARC for these domains through your DNS resolver (192.168.1.1). Up to 120 lookups, logged in the scan."; `kLiveIncludes = 'Also follows the SPF includes your record names, e.g. _spf.google.com.'`; `kSelectorsHelper = 'Find it as s= in the DKIM-Signature header of a message you sent.'`; `kNothingLookedUp = 'Nothing was looked up. VibeScan only checks a domain when you start a check.'`; `kDomainsCardTitle = 'Sending domains found in your code'`; `helpCommands(String domain)` → the four Windows commands and the two `dig TXT … +noall +answer` lines of spec §11.1 (`nslookup -type=txt example.com`, `nslookup -type=txt _dmarc.example.com`, `nslookup -type=txt <selector>._domainkey.example.com`, `nslookup -type=mx example.com`, `dig TXT example.com +noall +answer`, `dig TXT _dmarc.example.com +noall +answer`, with the domain substituted); `String? domainProblem(String raw, {required bool live})` (Dart mirror of spec §5.8 steps 1–3 for ASCII input — non-ASCII labels are left to the server; returns the server's `REFUSAL_TEXT` sentence or null); `emailLabel(List<String> domains)` ("Email · a.dev +2").

- [ ] **Step 1: Write the tests** (abridged; every listed function gets at least one exact-string assertion)

```dart
test('summary.email parses the spec shape and survives junk', () {
  final block = EmailBlock.tryParse({
    'mode': 'pasted',
    'domains': [{'domain': 'shop.dev', 'org_domain': 'shop.dev', 'records': [{'type': 'spf', 'name': 'shop.dev',
      'state': 'found', 'source': 'nslookup', 'raw': 'v=spf1 +all\u202e', 'facts': {'lookups': 0, 'lookups_exact': true, 'all': '+all'},
      'terms': [{'text': '+all', 'meaning': 'Any server', 'lookups': null, 'rule': 'spf.all_pass'}], 'finding_ids': [41]}],
      'not_checked': ['dmarc'], 'selectors_tried': 0, 'selectors_note': null, 'message': null}],
    'dns': null})!;
  final rec = block.domains.single.records.single;
  expect((rec.type, rec.findingIds, rec.terms.single.rule), ('spf', [41], 'spf.all_pass'));
  expect(rec.raw.contains('\u202e'), isFalse);
  expect(EmailBlock.tryParse('junk'), isNull);
  expect(EmailBlock.tryParse({'domains': 'x'})!.domains, isEmpty);
});

test('harvested domains are null without the key and parsed with it', () {
  expect(harvestedDomains(fakeScan(summary: fakeSummary())), isNull);
  final scan = fakeScan(summary: RiskSummary.fromJson({'email_domains': [{'domain': 'shop.dev', 'registrable': 'shop.dev',
    'confidence': 'high', 'evidence': [{'file': '.env.example', 'line': 1, 'kind': 'key', 'key': 'MAIL_FROM'}],
    'count': 3, 'providers': ['sendgrid']}]}));
  expect(harvestedDomains(scan)!.single.evidence.single.key, 'MAIL_FROM');
});

test('copy is exact', () {
  expect(emailCoverageCopy('records_not_provided'), 'some records were not pasted, so they were not checked');
  expect(notCheckedLine(['mx', 'mta_sts', 'tls_rpt', 'bimi']), 'Not checked: MX, MTA-STS, TLS-RPT, BIMI were not pasted');
  expect(notCheckedLine(['mx']), 'Not checked: MX was not pasted');
  expect(dnsIncompleteLine(2), 'Some DNS lookups did not finish (2 timed out)');
  expect(domainProblem('shop.local', live: true), 'shop.local is a private name, so it cannot be looked up');
  expect(domainProblem('shop.local', live: false), isNull);
  expect(domainProblem('192.0.2.1', live: false), '192.0.2.1 is an IP address, not a domain');
  expect(emailLabel(['a.dev', 'b.dev', 'c.dev']), 'Email · a.dev +2');
});

test('API calls use the right paths and bodies', () async {
  final log = <http.Request>[];
  final api = apiWith(recordingClient(log, (req) => switch (req.url.path) {
    '/api/email/checks' => {'items': []},
    '/api/scans' => {'scan_id': 's9'},
    '/api/scans/s1/diagnostics' => {'extra': {'dns': {'queries': [{'qname': 'shop.dev', 'qtype': 'TXT', 'transport': 'udp',
        'resolver': '127.0.0.1', 'rcode': 'NOERROR', 'answers': 1, 'ms': 3, 'outcome': 'ok'}]}}},
    _ => {'live_allowed': false, 'resolvers': [], 'resolver_error': null,
          'limits': {'max_domains': 5, 'max_queries': 120, 'wall_s': 60.0, 'max_paste_chars': 65536}},
  }));
  expect((await api.emailStatus()).limits.maxQueries, 120);
  await api.emailChecks(['a.dev', 'b.dev']);
  expect(log[1].url.queryParametersAll['domain'], ['a.dev', 'b.dev']);
  final draft = EmailTargetDraft(domains: ['shop.dev'], mode: 'live', pasted: 'x', declaredAbsent: {'shop.dev': ['dmarc']}, selectors: [], sourceScanId: null);
  expect(await api.startEmailCheck(draft, AttestationValue(owned: true, textVersion: 'email-v1', retyped: null, retypeMatches: true)), 's9');
  expect(jsonDecode(log[2].body)['target'], {'domains': ['shop.dev'], 'mode': 'live', 'selectors': [], 'source_scan_id': null});
  expect((await api.dnsQueries('s1')).single.outcome, 'ok');
});
```

- [ ] **Step 2: Implement the three files** per Interfaces.
- [ ] **Step 3: Commit and push once (run 1 of ≤ 3)** — commit `feat(frontend): email models, API calls and copy`; `git remote get-url origin` check; `git push origin feat/m6-lane-M6-F01`; watch the push run (`gh run list --branch feat/m6-lane-M6-F01 --event push --limit 1`, `gh run watch <id> --exit-status`). Expected: format, analyze and test `success` (no web build on task branches). On failure read `gh run view <id> --log-failed`, fix everything reported in one commit (`fix(frontend): address CI findings for M6-F01`), push again; a third failure stops the task and is reported.

### Task M6-F02: The email check form (domains, mode, paste with preview, selectors, attestation)

CI only: one push with tests and code (`feat/m6-lane-M6-F02`), at most two fix pushes.

**Files:**
- Create: `frontend/lib/features/email/email_form.dart`
- Test: `frontend/test/features/email/email_form_test.dart`

**Interfaces:**
- Consumes: M6-F01 `EmailApi` (`emailStatus`, `emailPreview`, `startEmailCheck`), `EmailTargetDraft`, `EmailStatus`, `EmailPreview`, copy (`kDomainsHelper`, `kLiveOff`, `liveOnLine`, `kLiveIncludes`, `kSelectorsHelper`, `helpCommands`, `domainProblem`, `previewStateLabel`, `sourceLabel`, `recordTypeLabel`); foundation `AttestationPanel(kind: 'email', onChanged:)`, `AttestationValue`; `apiClientProvider`, `scansProvider`; `go_router`.
- Produces: `final emailStatusProvider = FutureProvider.autoDispose<EmailStatus>(...)`; `const kPreviewDebounce = Duration(milliseconds: 600)`; `class EmailForm extends ConsumerStatefulWidget { const EmailForm({super.key, this.query = const {}}); final Map<String, String> query; }` — `query['domains']` (comma-separated, each trimmed, invalid ones still shown as chips with their problem), `query['mode']` (`live` preselects live when allowed), `query['from']` → `sourceScanId`.

Layout and keys (spec §11.1, top to bottom): domains chip input `TextField(key: Key('email-domains'))` (Enter, comma or space adds a chip `InputChip(key: Key('email-domain-chip-<domain>'))`, 1..5, helper `kDomainsHelper`, a chip's `domainProblem` shown under the field as `Text(key: Key('email-domain-error'))`); `SegmentedButton<String>(key: Key('email-mode'))` with segments `pasted` "Paste records" and `live` "Look up live" (disabled when `!status.liveAllowed`); under it either `kLiveOff` plus `TextButton(key: Key('email-settings-link'), child: Text('Settings'))` → `context.go('/settings')`, or `liveOnLine(status.resolvers.first)` and `kLiveIncludes` (a `resolverError` replaces the resolver line with that text); paste mode: `TextField(key: Key('email-paste'), maxLines: 12, style: monospace)`, counter `Text('$n / 65536', key: Key('email-paste-counter'))`, `ExpansionTile(key: Key('email-help'), title: Text('How do I get these?'))` listing `helpCommands(firstDomain)` with `IconButton(key: Key('email-copy-<i>'))` copying to the clipboard, plus "or copy the records from your DNS host's panel" and "or paste the headers of a message you sent (Show original in Gmail)"; `FilledButton.tonal(key: Key('email-preview-button'), child: Text('Check what I pasted'))` and the same call `kPreviewDebounce` after typing stops; preview rows per domain and type `Row(key: Key('email-preview-<domain>-<type>'))` with an icon (`check_circle` found, `cancel` missing, `remove` not pasted, `warning_amber` cut off) and `"${previewStateLabel(state)} (${sourceLabel(source)})"`; for each `not_provided` type except `dkim` a `CheckboxListTile(key: Key('email-absent-<domain>-<type>'), title: Text('There is no such record'))` feeding `declaredAbsent`; `"$n lines not recognised"` when `unrecognisedLines > 0`; per header selector "Selector s1 found in the message headers — paste s1._domainkey.<domain> to check it"; collapsed `ExpansionTile(key: Key('email-selectors-tile'), title: Text('DKIM selectors (optional)'))` with chip input `TextField(key: Key('email-selectors'))` and helper `kSelectorsHelper`; `AttestationPanel(kind: 'email', onChanged: …)`; `FilledButton(key: Key('email-start'), child: Text('Start check'))`, enabled only when every domain chip is valid for the mode, `attestation.owned`, and (paste mode) the last preview found ≥ 1 record; on press `startEmailCheck(...)`, then `ref.invalidate(scansProvider)` and `context.go('/scans/$id')`; an `ApiException` shows `Text(e.display, key: Key('email-error'))` under the button.

- [ ] **Step 1: Write the tests** (`email_form_test.dart`; fake `ApiClient` via `apiClientProvider.overrideWithValue(apiWith(recordingClient(log, respond)))`, `respond` serving `/api/email/status`, `/api/email/preview`, `/api/attestations/email` and `/api/scans`)

```dart
const statusOff = {'live_allowed': false, 'resolvers': [], 'resolver_error': null,
  'limits': {'max_domains': 5, 'max_queries': 120, 'wall_s': 60.0, 'max_paste_chars': 65536}};
const attest = {'kind': 'email', 'text_version': 'email-v1', 'explanation': null,
  'statement': 'I own these domains or I am authorised to check them.', 'public_text': null};
const preview = {'domains': [{'domain': 'shop.dev', 'records': [
    {'type': 'spf', 'name': 'shop.dev', 'state': 'found', 'source': 'dig', 'selector': null, 'raw_preview': 'v=spf1 -all'},
    {'type': 'dkim', 'name': 's1._domainkey.shop.dev', 'state': 'truncated', 'source': 'powershell', 'selector': 's1', 'raw_preview': 'v=DKIM1'}],
  'not_provided': ['dmarc', 'mx', 'mta_sts', 'tls_rpt', 'bimi'], 'selectors_from_headers': ['google']}],
  'unattributed': 0, 'unrecognised_lines': 3, 'warnings': []};

testWidgets('live lookups off: segment disabled, copy and Settings link', (tester) async {
  await pumpForm(tester, status: statusOff, query: {'domains': 'shop.dev'});
  expect(find.text(kLiveOff), findsOneWidget);
  expect(find.byKey(const Key('email-settings-link')), findsOneWidget);
  final seg = tester.widget<SegmentedButton<String>>(find.byKey(const Key('email-mode')));
  expect(seg.segments.firstWhere((s) => s.value == 'live').enabled, isFalse);
});

testWidgets('live lookups on: resolver line and includes line', (tester) async {
  await pumpForm(tester, status: {...statusOff, 'live_allowed': true, 'resolvers': ['192.168.1.1']}, query: {'domains': 'shop.dev', 'mode': 'live'});
  expect(find.text(liveOnLine('192.168.1.1')), findsOneWidget);
  expect(find.text(kLiveIncludes), findsOneWidget);
  expect(find.byKey(const Key('email-paste')), findsNothing);
});

testWidgets('preview rows, cut-off chip, absent toggle feeds declared_absent and Start waits for the tick', (tester) async {
  final log = await pumpForm(tester, status: statusOff, preview: preview, query: {'domains': 'shop.dev', 'from': 'code1'});
  await tester.enterText(find.byKey(const Key('email-paste')), 'shop.dev. IN TXT "v=spf1 -all"');
  await tester.pump(kPreviewDebounce);
  await tester.pumpAndSettle();
  expect(log.where((r) => r.url.path == '/api/email/preview'), hasLength(1));
  expect(find.descendant(of: find.byKey(const Key('email-preview-shop.dev-spf')), matching: find.text('Found (from dig)')), findsOneWidget);
  expect(find.descendant(of: find.byKey(const Key('email-preview-shop.dev-dkim')), matching: find.text('Cut off (from PowerShell)')), findsOneWidget);
  expect(find.text('3 lines not recognised'), findsOneWidget);
  expect(find.text('Selector google found in the message headers — paste google._domainkey.shop.dev to check it'), findsOneWidget);
  expect(tester.widget<FilledButton>(find.byKey(const Key('email-start'))).onPressed, isNull);
  await tester.tap(find.byKey(const Key('email-absent-shop.dev-dmarc')));
  await tester.tap(find.byKey(const Key('attest-owned')));
  await tester.pump();
  await tester.tap(find.byKey(const Key('email-start')));
  await tester.pumpAndSettle();
  final body = jsonDecode(log.lastWhere((r) => r.url.path == '/api/scans').body) as Map;
  expect(body['target'], {'domains': ['shop.dev'], 'mode': 'pasted', 'pasted': 'shop.dev. IN TXT "v=spf1 -all"',
      'declared_absent': {'shop.dev': ['dmarc']}, 'selectors': [], 'source_scan_id': 'code1'});
  expect(body['attestation'], {'owned': true, 'text_version': 'email-v1', 'retyped': null, 'confirmed_public': false});
});
```

Also, each with the assertion named:
- `invalid domains block Start` — query `domains=shop.local,192.0.2.1`, mode live allowed → `email-domain-error` shows `'192.0.2.1 is an IP address, not a domain'`; Start disabled.
- `server errors show under Start` — `/api/scans` answers `422 paste_unattributed` (message + hint) → `email-error` shows `ApiException.display` of that envelope.
- `success opens the waiting screen` — through `pumpRouted` with `/scans/:id` stubbed: after Start, the location is `/scans/s9`.
- `the help panel lists the commands for the first domain` — expanding `email-help` shows `nslookup -type=txt _dmarc.shop.dev`; tapping `email-copy-1` puts it on the clipboard (`SystemChannels.platform` mock).
- `the counter counts characters` — after entering 12 characters, `email-paste-counter` reads `12 / 65536`.

(`pumpForm(tester, {status, preview, query})` in this file: builds the respond function, pumps `EmailForm(query: query)` with `pumpHost`, returns the request log.)

- [ ] **Step 2: Implement `email_form.dart`** per Interfaces (design-pass components and `VsText`/`VsColors`; record text monospace and escaped).
- [ ] **Step 3: Commit and push once (run 1 of ≤ 3)** — commit `feat(frontend): email check form with paste preview and live-lookup state`; push `feat/m6-lane-M6-F02` and watch as in M6-F01. Expected: format, analyze, test `success`.

### Task M6-F03: Email results sections (record cards, explained terms, coverage line, lookups)

CI only: one push with tests and code (`feat/m6-lane-M6-F03`), at most two fix pushes.

**Files:**
- Create: `frontend/lib/features/email/email_results.dart`, `frontend/lib/features/email/record_card.dart`
- Test: `frontend/test/features/email/email_results_test.dart`

**Interfaces:**
- Consumes: M6-F01 `EmailBlock`, `EmailRecord`, `EmailTerm`, `EmailApi.dnsQueries`, copy (`recordTypeLabel`, `recordStateLabel`, `sourceLabel`, `notCheckedLine`, `dnsIncompleteLine`, `kNoIssuesChecked`); foundation `nonCodeFindingsProvider` (`FutureProvider.autoDispose.family<FindingsPage, String>`), `ScanSummary.email/target/summary`, `scanProvider`; `Finding`, `severityLabel`, the design-pass severity colours; `escapeControlChars`.
- Produces (`email_results.dart`): `List<Widget> emailResultsSections(BuildContext context, ScanSummary scan)` (the kind's `SectionsFor`); `String? emailStateLine(ScanSummary scan)` (`kNoIssuesChecked` when `scan.summary?.total == 0` and `scan.coverage?['email_auth'] == 'partial'`, else null; the coverage reason comes from `summary.raw['coverage_reasons']`); `final dnsQueriesProvider = FutureProvider.autoDispose.family<List<DnsQueryRow>, String>(...)`; `String checkAgainLocation(ScanSummary scan)` → `/scan/new?kind=email&domains=<comma-joined, encoded>&mode=<pasted|live>` plus `&from=<source_scan_id>` when set.
- Produces (`record_card.dart`): `class RecordCard extends StatelessWidget { const RecordCard({super.key, required this.record, required this.findings}); final EmailRecord record; final Map<int, Finding> findings; }`.

Sections (spec §11.4, in order): header `Text('Email check · ${domains.join(', ')}', key: Key('email-header'))` with a mode chip "Pasted"/"Live", `TextButton(key: Key('email-check-again'), child: Text('Check again'))` → `context.go(checkAgainLocation(scan))`, and when `target.source_scan_id` is set `TextButton(key: Key('email-from-scan'))` reading `"From scan <display name>"` (from `scanProvider(sourceId)`; `"From the code scan"` while loading or on error) → `/scans/<id>/findings`; the coverage line `Text(key: Key('email-coverage-line'))` when partial — `records_not_provided` → `notCheckedLine(<not_checked types of every domain, de-duplicated, in record order>)`, `dns_incomplete` → `dnsIncompleteLine(<records with note "timed out">)`; per domain a `SectionTitle(domain)` then one `RecordCard` per record (key `email-record-<domain>-<index>`), then a "This message" card (key `email-message-<domain>`) listing `method=result` lines when `message` is set, and `selectors_note` as a plain line; in live mode a collapsed `ExpansionTile(key: Key('email-lookups'), title: Text('DNS lookups (${dns.queries})'))` whose rows (`email-lookup-<i>`, monospace) read `"${qtype} ${qname} → ${outcome} · ${ms} ms"` from `dnsQueriesProvider(scan.id)`, loaded on expand.

`RecordCard`: title row `"${recordTypeLabel(type)} · ${name}"`, a state chip `Text(recordStateLabel(state), key: Key('record-state'))` (icon + text, never colour alone), `sourceLabel(source, ms: facts/query ms)`; the raw record in a monospace `SelectableText(key: Key('record-raw'))` with a copy `IconButton(key: Key('record-copy'))` (empty raw → `"(no record at $name)"`); **Explained**: one row per term — `term.text` (monospace) → `term.meaning`; a term with `rule != null` whose matching finding (`findings` value with `ruleId == 'vibescan.email.' + rule` among `record.findingIds`) exists is highlighted with that finding's severity colour and a leading severity `Icon`, key `record-term-<i>`, wrapped in `Semantics(label: 'Caused: <finding title>')`; SPF adds `Text(key: Key('record-lookups'))` "DNS lookups: 7 of 10" or "at least 4 of 10 — includes not checked" (`facts.lookups`, `facts.lookups_exact`); **Issues**: per id in `findingIds` present in `findings`, `Text("${severityLabel(f.severity)} · ${f.title}", key: Key('record-finding-<id>'))`. No text in a card is a link; URLs inside records are plain text.

- [ ] **Step 1: Write the tests** (`email_results_test.dart`; `nonCodeFindingsProvider` and `dnsQueriesProvider` overridden)

```dart
final block = {'mode': 'pasted', 'dns': null, 'domains': [{'domain': 'shop.dev', 'org_domain': 'shop.dev',
  'not_checked': ['mx', 'mta_sts', 'tls_rpt', 'bimi'], 'selectors_tried': 0, 'selectors_note': null,
  'message': {'from': 'shop.dev', 'results': [{'method': 'dmarc', 'result': 'fail'}]},
  'records': [
    {'type': 'spf', 'name': 'shop.dev', 'state': 'found', 'source': 'nslookup', 'selector': null, 'note': null,
     'raw': 'v=spf1 include:_spf.google.com +all', 'facts': {'lookups': 1, 'lookups_exact': false, 'all': '+all'},
     'terms': [{'text': 'v=spf1', 'meaning': 'This is an SPF record.', 'lookups': null, 'rule': null},
               {'text': '+all', 'meaning': 'Mail from any other server: pass.', 'lookups': null, 'rule': 'spf.all_pass'}],
     'finding_ids': [41]},
    {'type': 'bimi', 'name': 'default._bimi.shop.dev', 'state': 'found', 'source': 'pasted', 'selector': null, 'note': null,
     'raw': 'v=BIMI1; l=https://evil.example/logo.svg', 'facts': {}, 'terms': [], 'finding_ids': []}]}]};
final scan = fakeScan(id: 'e1', kind: 'email', status: 'done', coverage: const {'email_auth': 'partial'}, target: {'label': 'Email · shop.dev', 'domains': ['shop.dev'],
    'mode': 'pasted', 'source_scan_id': null}, email: block,
    summary: RiskSummary.fromJson({'total': 1, 'coverage': {'email_auth': 'partial'},
        'coverage_reasons': {'email_auth': 'records_not_provided'}}));
final finding = fakeFinding(id: 41, severity: 'critical', title: 'SPF lets any server send mail as shop.dev',
    ruleId: 'vibescan.email.spf.all_pass', sourceTool: 'email');

testWidgets('record cards, explained terms, issues and the coverage line', (tester) async {
  await pumpSections(tester, scan, findings: [finding]);
  expect(find.text('Email check · shop.dev'), findsOneWidget);
  expect(find.text('Not checked: MX, MTA-STS, TLS-RPT, BIMI were not pasted'), findsOneWidget);
  final spf = find.byKey(const Key('email-record-shop.dev-0'));
  expect(find.descendant(of: spf, matching: find.text('Found')), findsOneWidget);
  expect(find.descendant(of: spf, matching: find.text('at least 1 of 10 — includes not checked')), findsOneWidget);
  expect(find.descendant(of: spf, matching: find.text('Critical · SPF lets any server send mail as shop.dev')), findsOneWidget);
  expect(find.bySemanticsLabel('Caused: SPF lets any server send mail as shop.dev'), findsOneWidget);
  expect(find.text('dmarc=fail'), findsOneWidget);
});

testWidgets('record text is never a link', (tester) async {
  await pumpSections(tester, scan, findings: [finding]);
  final bimi = find.byKey(const Key('email-record-shop.dev-1'));
  expect(find.descendant(of: bimi, matching: find.byType(SelectableText)), findsOneWidget);
  expect(find.descendant(of: bimi, matching: find.byType(InkWell)), findsNothing);
});

test('state line and check-again location', () {
  expect(emailStateLine(scan), isNull);  // one finding
  final clean = fakeScan(kind: 'email', status: 'done', coverage: const {'email_auth': 'partial'}, target: scan.target, email: block,
      summary: RiskSummary.fromJson({'total': 0, 'coverage': {'email_auth': 'partial'}}));
  expect(emailStateLine(clean), 'No issues in what was checked');
  expect(checkAgainLocation(scan), '/scan/new?kind=email&domains=shop.dev&mode=pasted');
});
```

Also, each with the assertion named:
- `live scans list their DNS lookups` — `mode: live`, `dns.queries: 2`: the tile reads `DNS lookups (2)`; expanding shows `TXT _dmarc.shop.dev → ok · 3 ms`.
- `dns_incomplete shows the timed-out count` — a record with `state: lookup_failed`, `note: timed out` and reason `dns_incomplete` → `Some DNS lookups did not finish (1 timed out)`.
- `the from-scan link names the code scan` — `source_scan_id: 'c1'`, `scanProvider('c1')` overridden with `displayName: 'shop.zip'` → `From scan shop.zip`; tapping goes to `/scans/c1/findings`.
- `bidi and control characters are escaped` — a raw record containing `\u202e` renders without it.

(`pumpSections(tester, scan, {findings})` in this file: `pumpHost(tester, Builder(builder: (c) => ListView(children: emailResultsSections(c, scan))), overrides: [nonCodeFindingsProvider(scan.id).overrideWith(...), ...])`.)

- [ ] **Step 2: Implement `email_results.dart` and `record_card.dart`** per Interfaces.
- [ ] **Step 3: Commit and push once (run 1 of ≤ 3)** — commit `feat(frontend): email results with explained record cards`; push `feat/m6-lane-M6-F03` and watch as in M6-F01. Expected: format, analyze, test `success`.

### Task M6-F04: Sending-domains card on code results and the `emailKind` registration

CI only: one push with tests and code (`feat/m6-lane-M6-F04`), at most two fix pushes; then the lane-end full run.

**Files:**
- Create: `frontend/lib/features/email/domains_card.dart`
- Modify (replace the foundation stub entirely): `frontend/lib/features/email/email_kind.dart`
- Test: `frontend/test/features/email/domains_card_test.dart`, `frontend/test/features/email/email_kind_test.dart`

**Interfaces:**
- Consumes: M6-F01 `harvestedDomains`, `HarvestedDomain`, `EmailApi.emailChecks`, `EmailCheck`, copy (`kDomainsCardTitle`, `kNothingLookedUp`, `emailCoverageCopy`); M6-F02 `EmailForm`; M6-F03 `emailResultsSections`, `emailStateLine`; foundation `ScanKindUi`, `KindStep`, `kScanKinds`, `kCodeResultsCards`, `NewScanPage(initialKind:, kindQuery:)`, `NonCodeResultsShell`, `ScanSummary.isCode/target`.
- Produces (`domains_card.dart`): `final emailChecksProvider = FutureProvider.autoDispose.family<List<EmailCheck>, String>(...)` (family key = the domains joined by `,`); `Widget? emailDomainsCard(BuildContext context, ScanSummary scan)` (null unless `scan.isCode` and `harvestedDomains(scan)` is a non-empty list); `class DomainsCard extends ConsumerWidget { const DomainsCard({super.key, required this.scan, required this.domains}); }`; `String shortDate(DateTime t)` (`'3 Nov'`, local time).
- Produces (`email_kind.dart`): `List<KindStep> emailSteps(ScanSummary scan)` → `[KindStep('parse', 'Reading records'), if (scan.target?['mode'] == 'live') KindStep('dns', 'Looking up DNS'), KindStep('evaluate', 'Checking'), KindStep('summary', 'Writing the results'), KindStep('done', 'Done')]`; `final emailKind = ScanKindUi(kind: 'email', label: 'Email', icon: Icons.mail_outline, enabled: true, form: (context, query) => EmailForm(query: query), steps: emailSteps, resultsSections: emailResultsSections, codeResultsCards: const [emailDomainsCard], coverageCopy: emailCoverageCopy, stateLine: emailStateLine)` (top-level functions so the constructor can stay `const`-compatible as the foundation's typedefs require).

Card (spec §11.2): `Card(key: Key('email-domains-card'))` titled `kDomainsCardTitle`; per domain (at most 10) a row `email-domain-row-<domain>`: the domain (escaped), a confidence chip ("high"/"medium"/"low" words, not colour alone), `"found in .env.example:12 (MAIL_FROM)"` for the first evidence (`" (KEY)"` only when `key` is set) plus `" (+N more)"` when `count > 1`, `"sends via SendGrid"` for providers (`sendgrid` "SendGrid", `mailgun` "Mailgun", `google` "Google", `microsoft` "Microsoft 365", `ses` "Amazon SES", `postmark` "Postmark", `resend` "Resend", `zoho` "Zoho", `mandrill` "Mailchimp Transactional"), then either `TextButton(key: Key('email-check-<domain>'), child: Text('Check email authentication'))` or, when `emailChecks` has an entry, `Text('Last checked ${shortDate(finishedAt)}: grade ${grade ?? '–'}${coverage == 'partial' ? ' (not everything was checked)' : ''}')` (R102: a partial check still has a computed grade; only the copy changes) and `TextButton(key: Key('email-check-<domain>'), child: Text('Check again'))`; both buttons `context.go('/scan/new?kind=email&domains=${Uri.encodeComponent(domain)}&from=${Uri.encodeComponent(scan.id)}')`. Footer `kNothingLookedUp`. A failed checks request still shows the rows with the "Check email authentication" buttons. Nothing on this card sends a lookup.

- [ ] **Step 1: Write the tests**

```dart
final harvested = RiskSummary.fromJson({'email_domains': [
  {'domain': 'shop.dev', 'registrable': 'shop.dev', 'confidence': 'high', 'count': 3, 'providers': ['sendgrid'],
   'evidence': [{'file': '.env.example', 'line': 12, 'kind': 'key', 'key': 'MAIL_FROM'}]},
  {'domain': 'help.shop.dev', 'registrable': 'shop.dev', 'confidence': 'medium', 'count': 1, 'providers': [],
   'evidence': [{'file': 'server/mailer.js', 'line': 6, 'kind': 'sender', 'key': null}]}]});

testWidgets('the card lists domains, evidence, providers and the last check', (tester) async {
  final log = await pumpCard(tester, fakeScan(id: 'c1', status: 'done', summary: harvested), checks: [
    {'domain': 'shop.dev', 'scan_id': 'e1', 'status': 'done', 'mode': 'pasted', 'finished_at': '2026-11-03T10:00:00Z',
     'grade': 'B', 'coverage': 'partial', 'counts': {'critical': 1, 'high': 0, 'medium': 0, 'low': 0, 'info': 0}}]);
  expect(find.text('Sending domains found in your code'), findsOneWidget);
  expect(find.text('found in .env.example:12 (MAIL_FROM) (+2 more)'), findsOneWidget);
  expect(find.text('sends via SendGrid'), findsOneWidget);
  expect(find.text('Last checked 3 Nov: grade B (not everything was checked)'), findsOneWidget);
  expect(find.descendant(of: find.byKey(const Key('email-check-help.shop.dev')), matching: find.text('Check email authentication')), findsOneWidget);
  expect(find.text('Nothing was looked up. VibeScan only checks a domain when you start a check.'), findsOneWidget);
  expect(log.single.url.queryParametersAll['domain'], ['shop.dev', 'help.shop.dev']);
});

testWidgets('the card is absent for old scans, empty lists and non-code scans', (tester) async {
  final got = <Widget?>[];
  await pumpHost(tester, Builder(builder: (c) {
    got
      ..add(emailDomainsCard(c, fakeScan(status: 'done', summary: fakeSummary())))
      ..add(emailDomainsCard(c, fakeScan(status: 'done', summary: RiskSummary.fromJson({'email_domains': []}))))
      ..add(emailDomainsCard(c, fakeScan(kind: 'email', status: 'done', summary: harvested)));
    return const SizedBox();
  }));
  expect(got, [null, null, null]);
});
```

Also, each with the assertion named:
- `Check email authentication opens the prefilled form` — through `pumpRouted` with `/scan/new` routed to the real `NewScanPage` (`initialKind`/`kindQuery` from the query, as `app.dart` does): tapping `email-check-help.shop.dev` lands on `/scan/new?kind=email&domains=help.shop.dev&from=c1`, the `new-scan-kind` segment `email` is selected and the chip `email-domain-chip-help.shop.dev` is shown.
- `the card sits after the verdict row on code results` — `kCodeResultsCards` contains `emailDomainsCard`; `ResultsPage` for a done code scan with `harvested` shows `email-domains-card` (results-page test harness from `test/features/results/`).
- `emailKind is enabled and wires every slot` (`email_kind_test.dart`) — `kScanKinds['email']!.enabled`, label `'Email'`, icon `Icons.mail_outline`; `emailSteps` of a pasted scan has phases `[parse, evaluate, summary, done]` and of a live scan `[parse, dns, evaluate, summary, done]`; `coverageCopy('dns_incomplete') == 'some DNS lookups did not finish'`; `NonCodeResultsShell` for a done email scan (findings + sections overridden) renders `email-header` and, with zero findings and partial coverage, the state line `No issues in what was checked` and never `No issues found`.
- `the waiting shell shows the DNS lines` — `NonCodeScanView` for a running live email scan in phase `dns` with two egress events: `kind-step-dns` is current and both egress messages are listed.

(`pumpCard(tester, scan, {checks})` in this file: `pumpHost` with `apiClientProvider` overridden by a `recordingClient` answering `/api/email/checks` with `{'items': checks}`; returns the request log.)

- [ ] **Step 2: Implement `domains_card.dart` and replace `email_kind.dart`** per Interfaces.
- [ ] **Step 3: Commit and push once (run 1 of ≤ 3)** — commit `feat(frontend): sending-domains card on code results and the email scan kind`; push `feat/m6-lane-M6-F04` and watch as in M6-F01. Expected: format, analyze, test `success`.
- [ ] **Step 4: Lane-end full run** (after every M6 task is merged into `feat/m6-lane`; ≈ 28 billable minutes, once)

```bash
git remote get-url origin   # must be https://github.com/muhammadumer-waheed/vibescan.git
git push origin feat/m6-lane
gh workflow run ci.yml --ref feat/m6-lane -f scope=full
gh run watch "$(gh run list --workflow ci.yml --branch feat/m6-lane --limit 1 --json databaseId -q '.[0].databaseId')" --exit-status
git diff --stat plan/m3-m5-m6...feat/m6-lane -- backend/static/web
```
Expected: all six job instances green (backend ×2, frontend incl. the web build, scripts ×2, setup-windows); the foundation's tests (incl. `test_scan_kinds_api.py`, whose fixture clears and replaces kinds itself, R90) pass unchanged; the last command prints nothing (R37: no bundle commit in the lane).

---

## Dependency map

| Task | Needs | Why |
|---|---|---|
| M6-B01 Shapes, names, SPF | foundation | `check_target` |
| M6-B02 FakeDns | foundation | `dns_resolver_for_tests`, `no_real_network` |
| M6-F01 Frontend core | foundation FN2-06 | `createKindScan`, `AttestationValue`, `RiskSummary.raw` |
| M6-B03 DMARC, DKIM | B01 | `RecordObs`, `Observations`, `registrable` |
| M6-B04 MX, MTA-STS, TLS-RPT, BIMI, headers | B01 | shapes, `registrable` |
| M6-F02 Form | F01 | API, models, copy |
| M6-B05 Paste | B01, B03, B04 | `is_spf`, `looks_like_dmarc`, `parse_headers` |
| M6-B06 Rules | B01 | `Issue`, `clean_text` |
| M6-F03 Results sections | F01 | models, copy, `dnsQueries` |
| M6-B07 Evaluate, explain | B01, B03, B04, B05, B06 | every check, `to_draft` |
| M6-B08 Live | B01, B02, B03, B07 | names, `FakeDns`, DMARC/DKIM parsers; its tests evaluate live observations with `evaluate_domain` and use `vectors.KEYS` |
| M6-B09 Harvest | B01 | `normalise_domain(live=True)` |
| M6-B10 Kind validation | B01, B05 | names, `parse_paste` |
| M6-F04 Domains card + kind | F02, F03 | `EmailForm`, `emailResultsSections`, `emailStateLine` |
| M6-B11 Job + plugin | B07, B08, B09, B10 | evaluation, live, harvest step, validation |
| M6-B12 Email endpoints | B05, B08, B10, B11 | `parse_paste`, `discover_resolvers`, response models; its checks test runs real email scans for computed grades (R102) |
| M6-B13 Harvest in a scan, guard, smoke | B09, B11 | the registered step, a working email kind |

## WAVES

At most three tasks per wave; tasks in a wave touch disjoint files. A wave starts when every task of the previous wave is merged into `feat/m6-lane`. Backend tasks gate locally; frontend tasks gate in CI on their own task branch (≤ 3 runs each).

- **Wave 1:** M6-B01, M6-B02, M6-F01. Shared files: none (B01 creates `backend/app/email/__init__.py` and `backend/tests/unit/email/__init__.py`; B02's test lives in `backend/tests/integration/` so it needs neither).
- **Wave 2:** M6-B03, M6-B04, M6-F02. Shared files: none (B03 creates `tests/fixtures/email/keys.json`; B04 five modules + two tests; F02 one widget file + one test).
- **Wave 3:** M6-B05, M6-B06, M6-F03. Shared files: none (B05 creates `tests/fixtures/email/paste/**`).
- **Wave 4:** M6-B07, M6-B09. Shared files: none (B07 alone edits the earlier test files `test_spf.py`/`test_dkim.py`, moving their vectors to `vectors.py`).
- **Wave 5:** M6-B08, M6-B10, M6-F04. Shared files: none (B08 `selectors.py`, `live.py`, `test_live.py`; B10 `api_models.py`, `kind.py`, `test_kind.py`; F04 replaces the foundation stub `email_kind.dart`, owned by M6).
- **Wave 6:** M6-B11, then the one mid-lane `scope: backend` dispatch. Shared files: none.
- **Wave 7:** M6-B12, M6-B13, then the lane-end full run (M6-F04 Step 4). Shared files: none (B12 `app/api/email.py` + its test; B13 the `EXTRA_SMOKES` entry in `scripts/smoke_test.py`, R91 — M5 registers its own entry; merge-second rebases).

Cross-lane shared files: `scripts/smoke_test.py` (one `EXTRA_SMOKES` entry per lane, R91) only. M6 adds no fixture to `tests/conftest.py` (the `fake_dns` fixture lives in `tests/fakes/dns_server.py` and is imported by the test modules that use it).

## WAVES (cap 5)

The owner raised the per-lane cap to 5; this grouping replaces the cap-3 waves above when run with up to five parallel tasks. Same rules: every dependency in the map lands in an earlier wave, and tasks in one wave touch disjoint files.

- **Wave 1:** M6-B01, M6-B02, M6-F01. Shared files: none (B01 creates `backend/app/email/__init__.py` and `backend/tests/unit/email/__init__.py`; B02's test is in `tests/integration/`).
- **Wave 2:** M6-B03, M6-B04, M6-B06, M6-F02, M6-F03. Shared files: none (B03 `dmarc.py`, `dkim.py`, `tests/fixtures/email/keys.json`; B04 `mx/mtasts/tlsrpt/bimi/headers.py`; B06 `rules.py`; F02 `email_form.dart`; F03 `email_results.dart`, `record_card.dart`; each with its own test files).
- **Wave 3:** M6-B05, M6-B09, M6-F04. Shared files: none (B05 `paste.py`, `tests/fixtures/email/paste/**`; B09 `harvest.py`, `tests/fixtures/projects/mail-vibe/**`; F04 `domains_card.dart`, replaces `email_kind.dart`).
- **Wave 4:** M6-B07, M6-B10. Shared files: none (B07 `explain.py`, `evaluate.py`, creates `tests/unit/email/vectors.py` and edits the import lines of `test_spf.py`/`test_dkim.py`; B10 `api_models.py`, `kind.py`, `test_kind.py`).
- **Wave 5:** M6-B08. Shared files: none.
- **Wave 6:** M6-B11, then the one mid-lane `scope: backend` dispatch. Shared files: none.
- **Wave 7:** M6-B12, M6-B13, then the lane-end full run (M6-F04 Step 4). Shared files: none inside the lane (B13's `EXTRA_SMOKES` entry in `scripts/smoke_test.py` is cross-lane, R91).


## Release notes (integration, R103)

- Run setup once more after updating (`uv.lock` changed: `dnspython`) — `run` refuses a changed lock.
- `VIBESCAN_NETWORK_OFF=1` now also stops live DNS lookups: an email check runs on pasted records only, a live one is refused (`dns_live_disabled`), and Settings shows the DNS switch as turned off by it (R106).

## Manual acceptance (after the post-merge bundle rebuild)

Spec §15 items 3 and 9, as written: on the dev Mac, with the toggle on, a live check of the owner's own domain finishes in under 10 s, every lookup shows in the waiting screen's DNS lines and in `/diagnostics` `extra.dns`, and switching the toggle off mid-check stops further lookups; on the brother's Windows PC, paste `nslookup -type=txt` output and run a pasted check, then turn the toggle on and run a live check — Windows Defender Firewall shows no prompt. Users run setup once more after the foundation's `uv.lock` change (dnspython); `run` refuses a stale lock (existing behaviour).

## Conflicts and open points against the contract and the foundation (listed, not resolved here)

Resolved by later rulings and removed: `read_settings_cached()` → `live.OptIn` (R96; `dns` is the email phase, steps parse/dns/evaluate stand); the DNS-tile inline note lands via the pre-lane task (R99); the FN2-02 kinds fixture clears/replaces kinds itself (R90); smoke flags and `EXTRA_SMOKES` are pre-seeded (R91); non-code scans are not auto-swept but are included in Clear history / bulk delete by the foundation (R101, no M6 change).

1. **Spec §6.4 query events** (plain `dns` events, `TXT _dmarc… → 1 record · 23 ms`) are replaced by R72's egress rows in `log_egress`'s format; the spec's diagnostic `dns` block is kept under `DiagnosticsOut.extra.dns`.
2. **Spec F13** (coverage copy in `core/status.dart`) is replaced by R75: the copy lives in `email_copy.dart` and reaches the shell through `ScanKindUi.coverageCopy`.
3. **Spec §11.4 FindingRows inside record cards** would duplicate the rows the foundation's `NonCodeResultsShell` already lists (R81); record cards show issue titles only (Plan decision 15).
4. **Spec §9.4 job-owned crash text** ("The email check stopped unexpectedly.") yields to R62's runner crash path (`"The scan stopped unexpectedly."` + `"Start the check again."`).
5. **Spec F10 `OutboundBudget`/`permit`** is replaced by R68/R71's `egress_session`; the per-domain query cap (40) is not a `netpolicy` limit name and is counted in `live.py`.
6. **Kind label**: the spec's tab "Email authentication" vs the contract stub's "Email"; the contract wins (Plan decision 18).
7. **Waiting steps**: FN2-06's `NonCodeScanView` falls back to step 0 for an unlisted phase, so M6 adds a `summary` step the spec does not list (Plan decision 17).
8. **`check_target("email")`** admits a leading `_` label for any name; M6 is stricter for user-typed domains (no `_`) and uses the `_` allowance only for record targets (`normalise_target`).
