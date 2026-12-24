# VibeScan design pass — HIG-informed UI, light/dark, results-first

Date: 2026-10-29. Status: draft for approval. Builds on the approved product spec
`docs/superpowers/specs/2026-10-16-vibescan-design.md` and the shipped M1 release
(`v0.1.0-m1`). This document changes how the app looks and behaves; it does not
change what the scanner finds.

## 1. Intent and why

The owner clicked through the M1 preview and found the UI functional but not
convincing: results did not feel worth the wait, navigation surprised him (Back
landed on a log page), a scan that scanned nothing looked like a success, and
three different logos appeared across the tab, rail and loader. He asked for the
app to be modelled on Apple's Human Interface Guidelines (HIG), with light and
dark modes and better colour.

The target user is still the owner's brother: a non-expert on Windows 10/11
using Edge or Chrome, running VibeScan locally. The product goal is unchanged —
help him find and understand security problems in projects he built with AI
tools — and this pass exists so that, after a scan, he immediately sees what
matters and trusts what he sees.

HIG is applied as **principles** (clarity, deference to content, consistent
navigation, progressive disclosure, honest feedback, accessibility), not as
Cupertino widgets. The app stays Flutter Material 3 on the web; it must look
native-quality in a Windows browser, not like an iPhone app in a window.

## 2. Goals, non-goals, anti-goals

**Goals**
1. A results screen that reads at a glance and expands in place for detail.
2. One status vocabulary everywhere, so "nothing ran" never looks like success.
3. Predictable navigation: Back always goes where the user came from, the logo
   always goes home, finished scans open their results directly.
4. Light and dark themes from semantic colour roles, following the OS by default
   with a user override; the dark palette is "Graphite".
5. A home screen that starts a scan, shows past scans, and offers three metrics
   that lead to action, including a Projects view.
6. A waiting screen that is pleasant to wait on: logo-as-loader, live findings
   as frosted notifications, live percentage.
7. One logo (mark E, "Sonar") across favicon, splash, rail, loader, notifications.
8. Accessibility baseline: contrast AA in both modes, keyboard operability,
   44 px minimum targets, semantics labels, reduce-motion respected.

**Non-goals**
- No new scanners, categories or detection logic. Semgrep (M2), AI (M4) and the
  other modules keep their milestones; this pass prepares the surfaces they fill.
- No accounts, login or encryption at rest (backlog: optional passphrase lock).
- No chunked uploads (backlog). The upload ceiling is the backend's 200 MB.
- No bundle pruning in this pass (backlog; see §10).

**Anti-goals** (would make this a failure even if it "works")
- Colour as the only signal anywhere.
- Decorative metrics (total scans, bytes, time taken, category pie charts).
- Glass or motion that makes a mid-range laptop stutter with no way to turn it off.
- Any page that says "done" or shows a green tick for a step that did nothing.
- Any new outbound request (fonts, icons, CDNs). The app stays fully local.

## 3. Constraints

- Flutter 3.47 web, Material 3 base, CanvasKit renderer, built only in GitHub
  CI (`ci.yml` frontend job); the committed bundle under `backend/static/web`
  must equal the CI build byte for byte (stamp check + diff already enforced).
- Backend contract in `docs/superpowers/plans/2026-10-16-00-interface-contract.md`
  stays the source of truth; additions in §9 extend it, never break it.
- Local-only: served same-origin by the FastAPI backend; CSP `connect-src 'self'`;
  all fonts, icons and animations vendored.
- Windows PowerShell/Edge/Chrome are the primary targets; macOS/Linux secondary.
- The brother never reads documentation: every state must explain itself.

## 4. Design system

### 4.1 Semantic colour roles (per mode)

Widgets reference roles only; raw hex lives in one theme file.

| Role | Light | Dark (Graphite) |
|---|---|---|
| background | `#F2F2F7` | `#141416` |
| surface (grouped panel) | `#FFFFFF` | `#1F1F23` |
| separator | `rgba(60,60,67,.12)` | `rgba(255,255,255,.08)` |
| label | `#1C1C1E` | `#ECECF1` |
| secondaryLabel | `#6D6D72` | `#A9A9B3` |
| tertiaryLabel | `#8E8E93` | `#7D7D87` |
| tint (one accent) | `#0A7CFF` | `#6FA8FF` |
| code background / text | `#1C1C1E` / `#F2F2F7` | `#0F0F11` / `#E3E3EA` |
| fix box bg / text | `#E8F7EE` / `#1B7A3D` | `#173125` / `#7BD49A` |
| glass fill / hairline | `rgba(255,255,255,.55)` / `rgba(255,255,255,.75)` | `rgba(40,40,46,.55)` / `rgba(255,255,255,.12)` |

Severity (always paired with an icon or label, never alone):

| Severity | Light | Dark |
|---|---|---|
| critical | `#D70015` | `#EF6B6B` |
| high | `#E8590C` | `#F0995C` |
| medium | `#C98A00` | `#E0C264` |
| low | `#3A7BD5` | `#78AEF5` |
| info | `#8E8E93` | `#8D8D96` |

Status colours: ok/clean = fix-box text colour; amber (nothing scanned) =
`#B7791F` light / `#E0C264` dark on `#FFF4DC` / `#3A3217`; failed = critical on
`#FFE5E5` / `#3D1C1C`. All text/background pairs must pass WCAG AA (4.5:1);
the builder verifies with a contrast test in the Flutter test suite.

### 4.2 Type ramp (Inter, vendored; JetBrains Mono for code)

Title 22/700 · Heading 17/600 · Body 14/400 · Secondary 13/400 · Caption 12/500
· Group label 12/600 uppercase, letter-spacing .06em. Negative letter-spacing
(−0.01 to −0.03em) on headings only. No other sizes.

### 4.3 Shape, elevation, glass

- Corner radius: 14 px for panels and cards, 10 px for inner elements, 999 for pills.
- Grouped panels on the background colour; one soft shadow in light mode
  (`0 1px 2px rgba(0,0,0,.05)`), none in dark.
- **Glass** = blurred, translucent fill with a hairline border (frosted). Setting
  `Glass: Off / Floating only / Everywhere` (default *Floating only*):
  - *Floating only*: notifications, percentage pill, dialogs, menus.
  - *Everywhere*: also the rail and grouped panels.
  - *Off*: solid surfaces. Also forced when the OS reports reduce-transparency,
    if Flutter exposes it; otherwise the user setting rules.

### 4.4 Motion

Easing `cubic-bezier(.2,.8,.2,1)`, 200–350 ms for UI; the loader runs at frame
rate. If the OS prefers reduced motion (`MediaQuery.disableAnimations`), the
loader stays centred and only fills, notifications appear without slide.

### 4.5 Logo — mark E "Sonar"

Three arcs widening upward into a V shape, with a probe dot beneath. Teal/blue
family: tint on dark backgrounds; on light backgrounds the near arc and dot use
the full teal (`#0C9A86`) and the two outer arcs a lighter **opaque** teal
(`#8DD3C8`); dark mode: `#7FE0D0` and `#3F8F84`. Never use transparency to
lighten the arcs (that is what made the first version look "covered").

Uses: favicon (16/32 px, PNG + SVG), app icon tile (gradient `#0FB5A0 → #0A7CFF`,
22 px radius at 96 px), splash, rail lockup ("VibeScan" wordmark 17/600 beside a
28 px mark), loader (§7), notification icon. The builder exports one SVG source
and generates the raster sizes; `frontend/web/icons/*` and `favicon.png` are
replaced; the Material `Icons.radar` placeholder is removed everywhere.

## 5. App frame and navigation

- **Left rail** (≥ 800 px): logo lockup (a Home link), then Dashboard, New scan,
  Projects, Settings; below a divider, a **Projects shortcuts** list: up to five
  most recently scanned projects, each with its name and latest grade dot;
  tapping opens that project. Under 800 px the rail collapses to a bottom bar
  with the four destinations and no shortcuts.
- **Back** on every page: pop if the router can, else go to Dashboard
  (shared helper, already in place).
- **Finished scans open results.** Any scan row for a done/failed/cancelled scan
  navigates to the results page; only queued/running scans open the waiting
  screen. A live transition to done *replaces* the waiting screen in history.
- **Step log** is reachable from the results page (activity icon) and from the
  waiting screen ("Show step log"); opening `/scans/<id>` by URL for a finished
  scan shows the log with a "View results" button and does not auto-forward.
- The **finding detail page is removed**; detail expands in place (§6). Deep
  links to `/scans/<id>/findings/<fid>` open results with that row expanded and
  scrolled into view.

## 6. Results screen (`/scans/<id>/findings`)

Order, top to bottom:

1. **Verdict row**: grade ring (grade letter inside; ring fill = risk) and a
   one-line verdict in plain words — "2 things to fix before you share this",
   "Nothing to fix — this scan came back clean", "Nothing was scanned: <reason>",
   "Scan failed: <error>". Meta line: file name · files scanned · "8 of 12 checks
   ran" · relative time. Actions: Rescan, Export (Export is disabled with a
   tooltip until M7 ships exports).
2. **Count tiles**: Critical / High / Medium / Low, each with a 3 px top edge in
   the severity colour; zero tiles render in tertiaryLabel with a separator edge.
3. **Segmented switcher**: All · Fix soon (critical+high+medium, open) · Worth a
   look (low+info, open) · Done (fixed or not-an-issue). Counts in the labels.
4. **Grouped lists**, one panel per group ("Fix soon", "Worth a look"), rows:
   coloured icon tile (category icon), plain-language title, `file · line N ·
   category`, tinted severity pill, chevron. Titles come from the existing
   finding title; a small mapping table in the frontend rewrites the most common
   Bandit/Semgrep titles into plain language (builder owns the table; unknown
   titles pass through escaped).
5. **Expanded row** (one at a time per group; tap again to collapse): one
   sentence on why it matters (remediation template summary), code context with
   the offending line highlighted (left border + tint wash), a green **Fix** box
   with the concrete change, actions **Mark as fixed** / **Not an issue** /
   **Reopen**, and a folded **Scanner details ▸** (rule id, scanner, confidence,
   raw message, evidence). Everything backend-sourced passes through
   `escapeControlChars`.
6. **Footer**: coverage sentence ("4 checks skipped (no JavaScript, PHP or Go
   files) · 1 not applicable"). Uses `summary.coverage` and the scan's inventory.

Empty and partial states follow §8. Filter rail (severity/category/status/search)
is replaced by the switcher plus a search field in the header; category filter
moves into a menu on the header. Server pagination stays (50 per page, "Load more").

## 7. Waiting screen (`/scans/<id>` while queued/running)

- Mostly open space on the background colour with two soft radial colour washes
  (so glass has something to blur).
- **Loader**: the Sonar mark at 120 px; its arcs light up outward with progress
  (0–33 % near arc, 33–66 % middle, 66–100 % far; the probe dot pulses). It trails
  beside the cursor (offset +70, +40 px, eased ~12 % per frame) and drifts back to
  centre when the pointer leaves the page; it is **below** every control
  (z-order) and ignores pointer events. The current step caption rides under it
  ("Unpacking your project…", "Running Bandit…"). At 100 % the mark completes,
  holds ~600 ms, then the route is replaced by results.
- **Live findings** appear top-right as glass notifications: icon tile,
  title, `file · line · severity`; click expands one sentence + fix hint; × dismisses;
  newest on top; max 4 visible, older collapse into "+N more". Source: scan
  events (M2). Until M2 emits per-finding events, the screen shows the step
  captions and percentage only; the notification component ships now and is
  wired when events exist (builder adds the event type to the contract, §9).
- **Percentage pill** bottom-right (glass): thin bar + "42 %"; **Show step log**
  bottom-left; **Cancel** top-right (glass button).
- Step log (existing stepper + events) uses the §8 vocabulary.

## 8. Status vocabulary (everywhere)

| State | Condition | Tile / icon | Label | Where the reason shows |
|---|---|---|---|---|
| Issues found | done, total > 0 | grade letter on severity-tinted tile | "2 issues · 1 medium, 1 low" | — |
| Clean | done, all requested categories ran, total 0 | green ✓ | "Clean" | coverage footer |
| Nothing scanned | done, `incomplete == true` | amber ! | "Nothing scanned" | `incompleteReason` inline (dashboard row, verdict, log) |
| Failed | status failed | red × | "Failed" | error + hint inline |
| Cancelled | status cancelled | grey ■ | "Cancelled" | — |
| Running | queued/running | mark spinner | "Scanning · 42 %" | — |

Progress steps: done = green ✓; **skipped = amber "–" with the reason**
("skipped: no Python files", "skipped: Bandit unavailable"); failed = red ×;
pending = outline. A scan with `incomplete == true` never shows an all-green
stepper.

## 9. Home, Projects, Settings, metrics

### 9.1 Home (`/`)
- Greeting by browser clock ("Good morning / afternoon / evening") plus the
  optional display name from Settings (blank by default → no name).
- **Drop zone** card: "Drop a project zip here to scan it · or choose a file ·
  up to 200 MB · nothing leaves this computer". Oversize file → inline message:
  "Zip only your source folder; skip node_modules, .venv, .git and build output".
- **At a glance** (hidden until the first scan has finished):
  1. *Still open across your projects*: open findings by severity + "N fixed
     since last week" (fixed = status changed to fixed/not-an-issue in 7 days).
  2. *Grade trend*: adapts — one scan per project → "3 projects · best B · worst D";
     rescans exist → most recently changed project with sparkline (last ≤ 8 grades)
     and "+N others improving"; tap → Projects.
  3. *What you run into most*: top three recurring rule families across all scans
     as bars; tap → pattern explainer (what it is, how to spot it, how to avoid it,
     from the remediation templates; M4 personalises).
- **Recent scans** list using §8.
- New scan page keeps mode + category chips (default Full) with ✓/– availability.

### 9.2 Projects (`/projects`, `/projects/<id>`)
- A **project** groups scans. Default grouping: identical upload display name
  (zip file name, case-insensitive, extension stripped). Users can **rename** a
  project and **merge** two projects (drag or "Merge into…"); merges are
  recorded so future uploads with either name land in the merged project.
- List: name, latest grade tile, sparkline, change since first scan, last scanned,
  Rescan button (re-uploads require the file; the button opens New scan with the
  project preselected). Detail: scans of that project newest first, using §8.

### 9.3 Settings additions
- Appearance: Theme (System / Light / Dark), Glass (Off / Floating only /
  Everywhere), Display name (optional).
- Existing capability cards and preferences stay, restyled to §4.

### 9.4 Backend additions (contract extensions; all additive)
- `projects` table: `id`, `name`, `created_at`; `project_aliases` (`alias_name` →
  `project_id`); `scans.project_id` (nullable, backfilled by name on migration).
  Endpoints: `GET /api/projects` (with latest grade, sparkline grades, counts),
  `GET /api/projects/{id}`, `PATCH /api/projects/{id}` (rename),
  `POST /api/projects/{id}/merge` (`{"from": "<other id>"}`).
- `GET /api/stats/overview`: open findings by severity, fixed-in-last-7-days
  count, top rule families (`{rule_family, count, title}`), project summary
  (projects, best, worst).
- Settings: `theme` (`system|light|dark`), `glass` (`off|floating|everywhere`),
  `display_name` (≤ 40 chars, control characters rejected).
- Scan events: define `finding` event payload (`finding_id, title, severity,
  file, line`) in the contract now; emission lands in M2.
- All new endpoints follow the local-only rules (X-VibeScan on mutating calls,
  error envelope) and get tests like the existing routers.

## 10. Left to the builder

- Exact Flutter widget structure, provider layout and test organisation (follow
  the existing `features/*` pattern; no new state library).
- The plain-language title mapping table and the pattern-explainer copy.
- Sparkline rendering (CustomPaint; no new package).
- Glass implementation (`BackdropFilter` + `ImageFilter.blur`, 18 px, saturate
  via `ColorFilter.matrix`), gated by the setting and reduce-transparency.
- Contrast verification method (a unit test over the role table).
- Favicon/raster export pipeline from the SVG (script in `scripts/`, run in CI or
  committed assets with a stamp — builder decides, consistent with the bundle rule).
- Migration strategy for `projects` backfill (name grouping at migration time).

Backlog (not in this pass): passphrase lock for the app; chunked uploads above
200 MB; pruning CanvasKit/skwasm variants from the bundle (43 MB → ~14 MB);
export formats (M7); AI-personalised explainers (M4); live finding events (M2).

## 11. Acceptance

- Every mockup decision above is visible in the preview server on a real scan
  (flask-vibe.zip), in both themes, with Glass on each setting.
- Nothing-scanned scan (notebook-only zip) shows amber everywhere and the reason.
- Back from results returns to Dashboard; logo returns Home; deep links work.
- `flutter test` covers: theme roles + contrast, status vocabulary mapping,
  navigation history, results expansion, waiting-screen z-order/reduce-motion,
  projects grouping/rename/merge, stats rendering, settings persistence.
- Backend tests cover projects/stats/settings endpoints and migration backfill.
- CI single gate stays green; bundle equals build; no outbound hosts in the bundle
  beyond the engine's dead-code defaults already accepted.

## 12. Decisions from the builder check

A reviewer planned from §1–11 and asked eight questions. None needed the owner;
all are settled here as the author's calls (the owner can overrule any of them).

1. **Triage statuses.** Add `fixed` to `Finding.status` (now `open | confirmed |
   fixed | false_positive | accepted_risk | dismissed`). UI mapping: "Mark as
   fixed" → `fixed`; "Not an issue" → `false_positive`; "Reopen" → `open`.
   Groups: *Fix soon* / *Worth a look* contain `open` and `confirmed`; *Done*
   contains `fixed`, `false_positive`, `accepted_risk`, `dismissed`. Add
   `findings.status_changed_at` (set on every status change).
2. **Schema migration, not a wipe.** `SCHEMA_VERSION` → 2 with a forward
   migration (SQLite `ALTER TABLE … ADD COLUMN`, `CREATE TABLE` for projects and
   aliases, then the name-based project backfill). Existing v0.1.0-m1 databases
   keep their scans. A DB at an unknown/higher version still hard-fails as today.
3. **Counting across rescans.** Metrics use each project's **latest** scan only.
   At scan finish the pipeline carries triage forward by fingerprint from the
   project's previous latest scan: `false_positive`, `accepted_risk`, `dismissed`
   carry over; `fixed` does **not** (a reappearing finding returns as `open`,
   because it was not fixed). "Fixed since last week" = manual `fixed` marks with
   `status_changed_at` in the last 7 days **plus** findings present in a
   project's previous scan and absent from its newest scan within that window
   (recorded as `resolved_at` on the old row by the carry-forward step).
4. **Attaching scans to projects.** `POST /api/scans` gains optional
   `project_id`. New scan gets a project selector, prefilled when opened from a
   project's or a result page's **Rescan** button (both open New scan; uploads
   are not retained, so there is no silent rerun). Without `project_id` the
   scan joins the project whose name or alias matches the upload's display name
   with its archive extension stripped (`.zip`, `.tar`, `.tar.gz`, `.tgz`;
   case-insensitive), else a new project is created with that name.
5. **Skip reasons.** Backend adds additive `summary.coverage_reasons:
   {category: code}` with codes `no_detector`, `scanner_unavailable`,
   `no_python_files`, `all_files_skipped`, `no_output`, `not_applicable`,
   `targeted_excluded`. Frontend owns the copy per code ("no detector yet",
   "Bandit unavailable — run setup again", "no Python files found", …) and
   builds the footer from counts per code (M1 wording: "3 checks have no detector
   yet · 1 not applicable"). The `incompleteReason` getter switches to these codes.
6. **Filters and pagination.** `GET /api/scans/{id}/findings` accepts
   comma-separated multi-value `severity` and `status`. The *All* view is one
   server-sorted list (severity desc) rendered with visual group headers; *Fix
   soon* / *Worth a look* / *Done* are separate queries. Segment counts come from
   a new additive `summary.by_status` map plus `by_severity`. Deep link
   `/scans/<id>/findings/<fid>`: fetch the finding by id (existing endpoint) and
   show it expanded in a pinned "Linked finding" panel above the list when it is
   not in the loaded page.
7. **Rule families and explainer text.** Frontend table `rule_id → family`
   (Bandit ids now; Semgrep rule-path prefixes in M2), same ownership as the
   title table. The expanded row's one-sentence "why" and the Fix box both come
   from the existing `remediation` text split at its first blank line (first
   paragraph = why, rest = fix; a trailing "See: <url>" becomes the Scanner
   details link). The pattern explainer copy (what / how to spot / how to avoid)
   is a frontend table keyed by family, written by the builder for the Bandit
   families present in M1; unknown families show the remediation text.
8. **Null grades.** Scans with `grade: null` are excluded from sparklines
   (rendered as a gap marker), from best/worst and from "change since first
   scan". The ring shows `!` for nothing-scanned, `×` for failed, `■` for
   cancelled, in the §8 colours, with no letter.
9. **Logo geometry.** Source SVG (viewBox 0 0 64 64), two-tone; `--near` is the
   full teal, `--far` the lighter opaque teal (§4.5):

   ```svg
   <svg viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg">
     <path d="M14 22 A24 24 0 0 0 50 22" fill="none" stroke="var(--far)"  stroke-width="5.5" stroke-linecap="round"/>
     <path d="M20 30 A16 16 0 0 0 44 30" fill="none" stroke="var(--far)"  stroke-width="5.5" stroke-linecap="round"/>
     <path d="M26 38 A8 8 0 0 0 38 38"   fill="none" stroke="var(--near)" stroke-width="5.5" stroke-linecap="round"/>
     <circle cx="32" cy="50" r="4.5" fill="var(--near)"/>
   </svg>
   ```

   Loader fill order: near arc + dot (0–33 %), middle arc (33–66 %), far arc
   (66–100 %); unlit arcs render in `separator`. On the gradient app-icon tile
   both tones are white (`--far` at full opacity, slightly lighter is not needed
   on the gradient).

## 13. Errata (reconciled with the contract addendum, 2026-10-29)

- §9.1 "fixed since last week": counts status `fixed` plus auto-resolved findings (absent
  from the next scan where the category ran), each finding once. "Not an issue" is not "fixed".
- §9.4 stats return `top_rules` (rule id, scanner, count, title; up to 50); the frontend groups
  them into families.
- §6 segment counts: Done from `summary.by_status`; Fix soon / Worth a look via filtered queries.
- §9.2 merging is via the "Merge into…" dialog only (no drag).
- §6 meta line "files scanned" uses the new `summary.files_scanned`; the footer derives from
  `coverage_reasons` codes.
- Full rulings: `docs/superpowers/plans/2026-10-29-00-design-pass-contract.md`.
