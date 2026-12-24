# Design Pass — Frontend Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rebuild the VibeScan Flutter web UI on HIG principles — semantic light/Graphite-dark colour roles, one status vocabulary, the Sonar logo everywhere, a results-first page that expands in place, a waiting screen with a cursor-trailing loader and glass notifications, a metrics home, Projects, Appearance settings and pattern explainers — against the design-pass contract addendum, and ship it as a CI-built committed bundle.

**Architecture:** Same app, same patterns (`features/*` pages, Riverpod 3 providers in `core/providers.dart`, hand-written models in `core/models.dart`, `ApiClient` for every request). New `core/theme/` holds the role table (`VsColors` ThemeExtension), type ramp, shapes, contrast maths and the `VsPanel`/`GlassSurface` surfaces; new `core/status.dart`, `core/titles.dart`, `core/families.dart`, `core/explainers.dart` and `core/remediation.dart` are pure tables/functions with unit tests. `features/results/` replaces `features/findings/`; `features/scan_progress/` splits into the waiting screen and the step log; `features/projects/` and `features/patterns/` are new. Backend endpoints from the addendum may not exist yet: everything is built against the contract and tested with fakes/`MockClient`.

**Tech Stack:** Flutter 3.47.7 / Dart 3.13.5 (CI only), Material 3 base, go_router 18, flutter_riverpod 3, http (+`http/testing.dart`), desktop_drop, file_picker, url_launcher, re_highlight, flutter_animate (existing uses only), `package:web` + `dart:js_interop` behind a conditional import. No new packages.

**Spec:** `docs/superpowers/specs/2026-10-29-vibescan-design-pass-design.md` (frontend: §4–§8, §9.1–§9.3, §11, §12). **Binding contract:** `docs/superpowers/plans/2026-10-29-00-design-pass-contract.md` (field names, endpoints, reason codes and their copy — verbatim) on top of `docs/superpowers/plans/2026-10-16-00-interface-contract.md`. Rulings: `docs/superpowers/plans/REVIEW-NOTES.md`.

## Global Constraints

- **Flutter runs only in GitHub CI.** Never run, install or work around `flutter`/`dart` locally (CrowdStrike removes the binary). The `ci.yml` `frontend` job is the only toolchain: `dart format --output=none --set-exit-if-changed lib test` → `flutter analyze` (fatal infos/warnings) → `flutter test --reporter expanded` → `python3 -I scripts/check_build_stamp.py` (PR/main only) → `flutter build web --release --csp --no-web-resources-cdn` → `diff -r build/web ../backend/static/web -x .build-stamp -x .last_build_id` (PR/main only) → upload `web-build` artifact. This lane **does not edit `.github/workflows/ci.yml`** (the backend lane owns it).
- **Branch and trigger.** Worktree `$REPO` = `/Users/muhammad.waheed/Desktop/ali-dp-frontend` (`../ali-dp-frontend` from the main checkout), branch `$LANE` = `feat/design-pass-frontend`, based on `design/hig-pass` after the backend lane's DB-00 has landed. DB-00 adds `feat/design-pass-frontend` to the `ci.yml` push triggers and makes "Check the build stamp" and "Committed bundle equals the build" run only on `pull_request` and `main`. So every push to `$LANE` runs format → analyze → test → build web → upload `web-build`; the stamp/diff gate is enforced on the PR and on `main` after DF-14.
- **CI loop (used by every task; "run the CI loop").**
  ```bash
  git -C "$REPO" push -q origin "$LANE"
  gh run list --repo muhammadumer-waheed/vibescan --workflow ci.yml --branch "$LANE" --event push --limit 1 --json databaseId,headSha,status
  # confirm headSha == $(git -C "$REPO" rev-parse HEAD) (re-list after a few seconds if the run has not appeared), then:
  gh run watch <id> --repo muhammadumer-waheed/vibescan --exit-status --interval 20   # Bash timeout 600000; repeat if needed
  gh run view <id> --repo muhammadumer-waheed/vibescan --json jobs --jq '.jobs[] | select(.name=="frontend") | .steps[] | "\(.name)\t\(.conclusion)"'
  gh run view <id> --repo muhammadumer-waheed/vibescan --log-failed | tail -200   # on any failure
  gh run download <id> --repo muhammadumer-waheed/vibescan -n web-build -D <new empty dir>   # when a task needs the build
  ```
  `dart format` failures print the expected diff in the log; apply it by hand. Report run id + URL as evidence.
- **RED / GREEN.** RED = a push run whose **Test** step fails on the task's new tests. Because Analyze runs before Test, the RED commit contains the tests **plus compiling stubs** of every new signature (`throw UnimplementedError('DF-xx')` or a deliberately wrong constant) so format and analyze pass. GREEN = a push run in which **every** `frontend` step passes (format, analyze, test, build web, upload `web-build`); the stamp/diff steps do not run on push.
- **Bundle rule.** `backend/static/web/**` is replaced **only** in DF-14, byte for byte from the `web-build` artifact of a green push run of the final sources, then re-stamped with `python3 -I scripts/check_build_stamp.py --write` (flag verified in `scripts/check_build_stamp.py`; stamp = sha256 over `frontend/lib/**` + `frontend/pubspec.lock`). No other task touches `backend/static/web` or the stamp. The CI stamp and bundle-diff checks run on the PR to `design/hig-pass` and on `main`.
- **Backend may lag.** The addendum's endpoints and fields (projects, stats, `theme`/`glass`/`display_name`, comma-separated filters, `coverage_reasons`, `by_status`, `project_id`, `finding` events) may not exist yet when this lane runs. Build strictly against the addendum; tests use `test/support/fakes.dart` and `MockClient` through `ApiClient`; parsing stays lenient (missing → defaults); surfaces fed by new endpoints (sidebar shortcuts, At a glance) hide quietly on error.
- **No outbound hosts.** No fonts, icons, images or scripts from any network host; CSP `connect-src 'self'`; `web/index.html` may hold inline `<style>` and inline `<svg>`, never inline `<script>`. Inter + JetBrains Mono stay vendored.
- **No new packages.** `pubspec.yaml` `dependencies` and `pubspec.lock` stay unchanged for the whole lane (changing the lock would change the stamp inputs mid-lane). Unused packages (lottie, flutter_markdown_plus) stay declared.
- **Escaping.** Every backend-sourced string rendered anywhere (titles, file paths, project names, display name, errors, events, rule ids, remediation, top-rule titles) passes through `escapeControlChars` (`keepWhitespace: true` only for multi-line code/remediation).
- **Requests.** Every request — and every mutating one (`PATCH`, `POST`, `DELETE`) — goes through `ApiClient` (which adds `X-VibeScan: 1` and JSON `Content-Type`). Widgets never build `http` requests.
- **Tests assert behaviour.** Widget tests assert visible text, navigation history (`locationOf(router)`, `router.canPop()`), provider/request state (recorded `MockClient` requests and bodies) — never mere widget existence. Use `pump()` with explicit durations on pages with looping animation; never `pumpAndSettle()` there.
- **Colour is never the only signal.** Every coloured status carries a glyph (✓ ! × ■ –, grade letter) or a word; every severity colour is paired with its label.
- **Reduce motion.** `MediaQuery.disableAnimationsOf(context)` true ⇒ loader centred and static except the fill, no dot pulse, no toast slide, no chevron rotation, no ring scale-in. Tests set it with `tester.platformDispatcher.accessibilityFeaturesTestValue = const FakeAccessibilityFeatures(disableAnimations: true)` (reset with `addTearDown(tester.platformDispatcher.clearAccessibilityFeaturesTestValue)`).
- **Contrast AA.** A unit test over the role table asserts ≥ 4.5:1 for every text/background pair and ≥ 3:1 for every status glyph/background pair, in both modes (DF-01).
- **Targets and keyboard.** Interactive rows, chips, buttons and tiles are ≥ 44 × 44 px; every icon-only control has a `tooltip`/semantics label; all actions are reachable with Tab/Enter.
- **Glyphs.** Inter lacks ✓ ■ ▸ and the engine's fallback fonts are blocked by CSP, so ✓ × ■ ▸ are Material icons (`Icons.check_rounded`, `Icons.close_rounded`, `Icons.stop_rounded`, `Icons.chevron_right`); `!`, `–`, `·`, `…`, `—` are text.
- **Breakpoint.** Sidebar at width ≥ 800 px, bottom `NavigationBar` below 800 px (spec §5); `kRailMinWidth` becomes `800`.
- **Copy.** Strings quoted in this plan are exact (spec/contract copy verbatim; plan-chosen copy marked as such is still exact for tests).
- **Dart hygiene.** No deprecated APIs (`Color.withValues`, `WidgetStateProperty`, `MediaQuery.sizeOf`, `CardThemeData`, `DropdownMenu`); never import `dart:html`; `package:web` only inside `lib/core/platform_prefs_web.dart` behind a conditional export (VM tests cannot import it).
- **Commits.** Run git from `$REPO`; conventional prefixes (`feat(frontend):`, `test(frontend):`, `chore(frontend):`, `build(frontend):`). The commit messages in this plan are **subjects only**; implementers add their own attribution trailer.

## Plan decisions where the spec/contract is silent or contradicts itself

Listed so the reviewer can overrule them; each is implemented exactly as written here.

1. **AA text roles (spec §4.1 values fail AA as text).** Light `tint` on background is 3.52:1, `tertiaryLabel` 2.92:1, `amber` on `#FFF4DC` 3.33:1, `medium`/`high`/`low`/`info` on surface 2.95/3.58/4.22/3.26:1, white on `tint` 3.93:1; dark `tertiaryLabel` on surface 4.03:1, white on tint 2.41:1. Spec roles keep their hex for fills, edges, rings, icons and the logo; text uses added roles (values computed as the smallest darkening/lightening toward black/white that reaches ≥ 4.6:1 on background, surface and the 12 % pill). **Accepted by the coordinator; new hex values for the owner:**

   | New text role | Light | Dark | Used for |
   |---|---|---|---|
   | `tintText` | `#0869D9` | `#6FA8FF` (= spec tint) | links and tinted text |
   | `tintFill` | `#0971E8` | `#6FA8FF` (= spec tint) | filled-button background |
   | `onTint` | `#FFFFFF` | `#141416` | text on `tintFill` |
   | `tertiaryText` | `#6D6D71` | `#878791` | tertiary text (zero tiles, pending steps) |
   | `amberText` | `#946219` | `#E0C264` (= spec amber) | "Nothing scanned" / skipped text |
   | `criticalText` | `#CE0014` | `#EF6B6B` (= spec) | critical pill and failed text |
   | `highText` | `#B74609` | `#F0995C` (= spec) | high pill text |
   | `mediumText` | `#916300` | `#E0C264` (= spec) | medium pill text |
   | `lowText` | `#326BB9` | `#78AEF5` (= spec) | low pill text |
   | `infoText` | `#6C6C70` | `#94949C` | info pill text |

   Pill background = the severity colour at 12 % over `surface`. DF-01's contrast test pins every value.
2. **Clean / issues (cross-plan ruling).** A done, complete scan is *issues* when `by_status.open + by_status.confirmed > 0` (legacy summaries without `by_status`: when `total > 0`), otherwise *clean*: label `Clean` when `total == 0`, `Clean · N handled` when `total > 0`. Spec §8's "all requested categories ran" can never hold for an M1 Full scan (3 categories have no detector, `email_auth` is n/a); skipped checks are stated by the coverage footer.
3. **Segment counts (cross-plan ruling).** *Fix soon* and *Worth a look* come from `limit=1` queries (`total` of each severity×status filter); *Done* = the sum of `summary.by_status` for `fixed`, `false_positive`, `accepted_risk`, `dismissed` (overlaid live by the backend; a `limit=1` query only for legacy summaries without `by_status`); *All* = `summary.total`.
4. **Fix box fallback.** Bandit remediation is `issue.text` + `\n\nSee: <url>` (backend `normalize.py`), so the §12.7 split leaves the fix part empty for every M1 finding. Fix box text = rest-after-first-paragraph if non-empty, else the family's `avoid` sentence (DF-13 table), else the Fix box is hidden.
5. **Meta line (cross-plan ruling).** `summary.files_scanned` (added by the backend lane) is shown as `N files scanned` / `1 file scanned`, omitted when the field is absent; the footer uses reason codes, not the inventory.
6. **Footer wording** follows §6: `"<n> check(s) skipped (<copy>)"` joined with ` · `, e.g. `3 checks skipped (no detector yet) · 1 check skipped (not applicable to uploads)` (the §12.5 example wording differs slightly).
7. **Unknown rule families.** `top_rules` has no remediation or finding id, so an unknown family opened from Home shows "No write-up for this pattern yet." plus the rule id; when opened from a finding row (`?finding=<fid>`) it shows that finding's remediation (spec §12.7 fallback).
8. **Icons** are rendered in CI by a Flutter test (`toImage` → PNG) that writes `web/favicon.png` and `web/icons/*.png` when `CI=true`; `flutter build web` copies them into `build/web`, and every green push run's `web-build` artifact carries them: DF-02 commits them into `frontend/web` from its GREEN run, and DF-14 checks they still match its final artifact. The favicon additionally ships as hand-written `web/favicon.svg`. PNG favicons use the gradient tile (legible on light and dark tab strips).
9. **Reduce transparency.** Flutter exposes no reduce-transparency flag; on web the app reads `matchMedia('(prefers-reduced-transparency: reduce)')` (false where unsupported).
10. **Live transitions.** `done` seen live → fill to 100 %, hold 600 ms, `context.replace` to results; `failed`/`cancelled` seen live → `context.replace` to results immediately (results shows the verdict).
11. **Menus** get the glass fill colour without blur (Flutter popup routes expose no backdrop hook); toasts, pill, Cancel, dialogs, sidebar and panels get the full `GlassSurface`.

## Review Focus

1. **Huge backend strings** — a 5,000-character finding title and a 300-character single-token file path must not overflow a 390 px row; the collapsed row ellipsises at 2 lines, the expanded row shows the full escaped text (DF-05b, test "5,000-char title does not overflow and expands in full").
2. **Deep link to a finding outside the loaded page** — `/scans/abc/findings/151` when the finding is on page 4 opens results with a pinned, expanded "Linked finding" panel; after "Load more" brings it in, it is not listed twice (DF-05b, test "deep link to an unloaded finding pins it and is not duplicated").
3. **Display name with bidi/control characters** — a stored `display_name` of `Ali\u202Egnp.exe` must render escaped in the greeting, and Settings refuses to send names with control characters or over 40 characters (DF-08 "greeting escapes a bidi display name", DF-11 "display name with a control character is refused before PATCH").
4. **799 px window while scanning** — bottom-bar layout, loader active: the loader stays inside the body, Cancel / percentage pill / Show step log stay tappable over the loader, toasts fit `width − 32` (DF-06, test "799 px: controls tappable over the loader, loader clamped").
5. **M1-era scan without the new fields** (migrated v1 DB: no `coverage_reasons`, no `by_status`, `project_id` null, 0 files) — status mapping, reason, footer, results and Rescan must still work (DF-03 "legacy summary falls back", DF-05b "legacy scan renders and Rescan opens New scan without a project").

## File structure

```
frontend/
  assets/brand/sonar.svg                         spec §12.9 source (reference; not a pubspec asset)
  web/index.html  web/favicon.svg  web/favicon.png  web/icons/Icon-{192,512}.png  web/icons/Icon-maskable-{192,512}.png  web/manifest.json
  lib/app.dart                                   router (routes below), VibeScanApp (theme/darkTheme/themeMode)
  lib/core/theme.dart                            buildTheme(Brightness) from the role table (rewritten)
  lib/core/theme/vs_colors.dart                  VsColors ThemeExtension (light, dark), role getters
  lib/core/theme/vs_text.dart                    VsText ramp + textThemeFor()
  lib/core/theme/vs_shapes.dart                  radii, shadow, motion constants
  lib/core/theme/contrast.dart                   relativeLuminance(), contrastRatio()
  lib/core/theme/vs_panel.dart                   VsPanel (grouped panel / floating surface)
  lib/core/theme/glass.dart                      GlassPlacement, glassEnabled(), saturationMatrix(), GlassSurface
  lib/core/appearance.dart                       GlassLevel, Appearance, appearanceProvider, reduceTransparencyProvider, clockProvider
  lib/core/platform_prefs.dart (+ _stub, _web)   prefersReducedTransparency()
  lib/core/brand/sonar_mark.dart                 SonarTone, SonarMark, SonarAppIcon, sonarLitFractions()
  lib/core/status.dart                           ScanState, scanStateOf, labels, reason copy, footer, StatusTile, StatusLabel
  lib/core/titles.dart  lib/core/families.dart  lib/core/explainers.dart  lib/core/remediation.dart
  lib/core/{models,api_client,providers,format,navigation,responsive,widgets}.dart   extended
  lib/features/shell/app_shell.dart              sidebar (lockup, 4 destinations, project shortcuts) / bottom bar
  lib/features/results/{results_page,verdict_row,count_tiles,segments,finding_row,code_view,linked_finding}.dart
  lib/features/scan_progress/{scan_page,waiting_screen,sonar_loader,glass_toast,step_log}.dart
  lib/features/dashboard/{dashboard_page,at_a_glance}.dart
  lib/features/scan_new/{new_scan_page,archive_drop_zone}.dart
  lib/features/projects/{projects_page,project_detail_page,sparkline,project_dialogs}.dart
  lib/features/patterns/pattern_page.dart
  lib/features/settings/settings_page.dart
  test/support/{fakes,harness}.dart  test/core/**  test/features/**  test/brand/render_icons_test.dart
deleted by the end: lib/features/findings/** (+ tests), assets/lottie/** (+ lottie_test), Icons.radar, SeverityColors
```

Routes (final): `/`, `/scan/new` (`?project=<id>`), `/scans/:id`, `/scans/:id/findings`, `/scans/:id/findings/:fid`, `/projects`, `/projects/:id`, `/patterns/:family` (`?finding=<fid>`), `/settings`. `/findings/:fid` is removed (NotFoundPage).

**Shared test harness** (created in DF-01, used by every widget test):

```dart
// test/support/harness.dart
GoRoute stubRoute(String path, String label);            // Scaffold(body: Text(label))
String locationOf(GoRouter r);                           // r.routerDelegate.currentConfiguration.uri.toString()
ApiClient apiWith(MockClient mock);                      // base http://127.0.0.1:8000
MockClient recordingClient(List<http.Request> log, Object? Function(http.Request req) respond);  // JSON-encodes respond(); null → 204
Future<GoRouter> pumpRouted(WidgetTester tester, {required String initial, required List<RouteBase> routes,
    List<Override> overrides = const [], double width = 1200, double height = 900,
    ThemeMode themeMode = ThemeMode.light, bool disableAnimations = false});
// ProviderScope(retry: (_, _) => null, overrides) → MaterialApp.router(theme: buildTheme(Brightness.light),
// darkTheme: buildTheme(Brightness.dark), themeMode); sets tester.view size (dpr 1) and the fake accessibility
// features, registers the tear-downs, pumps twice, returns the router.
Widget host(Widget child, {ThemeMode themeMode = ThemeMode.light});   // ProviderScope + MaterialApp(theme/darkTheme, home: Scaffold(body: child))
Future<void> pumpHost(WidgetTester tester, Widget child, {List<Override> overrides = const [], double width = 1200,
    double height = 900, bool disableAnimations = false});           // sized view + host(child) + pump
```

---

### Task DF-01: Theme system (roles, ramp, shapes, contrast), appearance settings, test harness

**Files:**
- Create: `frontend/lib/core/theme/{vs_colors,vs_text,vs_shapes,contrast,vs_panel}.dart`, `frontend/lib/core/appearance.dart`, `frontend/lib/core/platform_prefs.dart`, `frontend/lib/core/platform_prefs_stub.dart`, `frontend/lib/core/platform_prefs_web.dart`, `frontend/test/support/harness.dart`
- Modify: `frontend/lib/core/theme.dart` (rewrite `buildTheme`; keep `kCodeStyle`; `SeverityColors` now built from `VsColors` so old widgets compile until DF-14), `frontend/lib/app.dart` (`VibeScanApp` becomes a `ConsumerStatefulWidget`), `frontend/lib/core/models.dart` (`AppSettings`), `frontend/test/support/fakes.dart` (`fakeSettings` gains `theme`, `glass`, `displayName`), `frontend/web/index.html` (`<meta name="color-scheme" content="light dark">`)
- Test: `frontend/test/core/theme_test.dart` (rewrite), `frontend/test/core/contrast_test.dart`, `frontend/test/core/appearance_test.dart`, `frontend/test/core/models_test.dart` (append)

**Interfaces:**
- Consumes: `settingsProvider` (`FutureProvider.autoDispose<AppSettings>`), `ApiClient`.
- Produces:
  - `class VsColors extends ThemeExtension<VsColors>` with `final Color` fields `background, surface, separator, label, secondaryLabel, tertiaryLabel, tint, codeBackground, codeText, fixBackground, fixText, glassFill, glassHairline, critical, high, medium, low, info, amber, amberBackground, failedBackground` (spec roles) and `tintText, tintFill, onTint, tertiaryText, amberText, criticalText, highText, mediumText, lowText, infoText` (AA text roles); `static const VsColors light`, `static const VsColors dark`; `static VsColors of(BuildContext)` (falls back to `light`); getters `Color get ok` (= `fixText`), `Color get failed` (= `critical`), `Color get failedText` (= `criticalText`); `Color severity(String s)`, `Color severityText(String s)` (unknown → info), `Color pillBackground(String s)` = `Color.alphaBlend(severity(s).withValues(alpha: 0.12), surface)`; `copyWith`, `lerp`.
  - `abstract final class VsText { static const TextStyle title, heading, body, secondary, caption, groupLabel; }` and `TextTheme textThemeFor(VsColors c)`.
  - `abstract final class VsShapes { panelRadius = 14.0; innerRadius = 10.0; pillRadius = 999.0; minTarget = 44.0; lightShadow = [BoxShadow(color: Color(0x0D000000), offset: Offset(0, 1), blurRadius: 2)]; ease = Cubic(0.2, 0.8, 0.2, 1.0); fast = Duration(milliseconds: 200); normal = Duration(milliseconds: 250); slow = Duration(milliseconds: 350); }`
  - `double relativeLuminance(Color c)`, `double contrastRatio(Color a, Color b)`.
  - `ThemeData buildTheme([Brightness brightness = Brightness.light])`.
  - `enum GlassLevel { off, floating, everywhere }`; `ThemeMode themeModeFrom(String? v)`; `GlassLevel glassLevelFrom(String? v)`; `String themeModeValue(ThemeMode m)` (`system|light|dark`); `String glassLevelValue(GlassLevel g)` (`off|floating|everywhere`).
  - `@immutable class Appearance { const Appearance({this.themeMode = ThemeMode.system, this.glass = GlassLevel.floating, this.displayName = ''}); }`; `final appearanceProvider = Provider<Appearance>` (from `ref.watch(settingsProvider).value`, defaults while loading/error); `final reduceTransparencyProvider = Provider<bool>((_) => prefersReducedTransparency())`; `final clockProvider = Provider<DateTime Function()>((_) => DateTime.now)`.
  - `bool prefersReducedTransparency()` (`platform_prefs.dart`: `export 'platform_prefs_stub.dart' if (dart.library.js_interop) 'platform_prefs_web.dart';` — stub returns `false`; web returns `web.window.matchMedia('(prefers-reduced-transparency: reduce)').matches`).
  - `class VsPanel extends StatelessWidget { const VsPanel({super.key, required this.child, this.padding = const EdgeInsets.all(16), this.floating = false, this.radius}); }` — solid `surface`, radius 14, `lightShadow` in light mode only, no border in this task (DF-12 adds glass).
  - `AppSettings` gains `final String theme` (default `'system'`), `final String glass` (default `'floating'`), `final String displayName` (default `''`); `fromJson` reads `theme`, `glass`, `display_name`; `toJson` writes them.
  - The harness functions listed under "Shared test harness".

- [ ] **Step 1: Write the failing tests**

`test/core/contrast_test.dart`:

```dart
void main() {
  test('relative luminance follows WCAG 2.x', () {
    expect(relativeLuminance(const Color(0xFFFFFFFF)), closeTo(1.0, 1e-9));
    expect(relativeLuminance(const Color(0xFF000000)), closeTo(0.0, 1e-9));
    expect(contrastRatio(const Color(0xFFFFFFFF), const Color(0xFF000000)), closeTo(21.0, 1e-9));
    const tint = Color(0xFF0A7CFF);
    expect(relativeLuminance(tint), closeTo(tint.computeLuminance(), 1e-6));
    expect(contrastRatio(tint, const Color(0xFFF2F2F7)), closeTo(3.52, 0.01)); // why tintText exists
  });

  for (final (name, c) in [('light', VsColors.light), ('dark', VsColors.dark)]) {
    final glass = Color.alphaBlend(c.glassFill, c.background);
    final text = <(String, Color, Color)>[
      for (final (fgName, fg) in [('label', c.label), ('secondaryLabel', c.secondaryLabel),
          ('tertiaryText', c.tertiaryText), ('tintText', c.tintText), ('fixText', c.fixText),
          ('amberText', c.amberText)])
        for (final (bgName, bg) in [('background', c.background), ('surface', c.surface), ('glass', glass)])
          ('$fgName on $bgName', fg, bg),
      ('codeText on codeBackground', c.codeText, c.codeBackground),
      ('fixText on fixBackground', c.fixText, c.fixBackground),
      ('amberText on amberBackground', c.amberText, c.amberBackground),
      ('criticalText on failedBackground', c.criticalText, c.failedBackground),
      ('onTint on tintFill', c.onTint, c.tintFill),
      ('label on fixBackground', c.label, c.fixBackground),
      ('label on amberBackground', c.label, c.amberBackground),
      ('label on failedBackground', c.label, c.failedBackground),
      for (final s in ['critical', 'high', 'medium', 'low', 'info'])
        for (final (bgName, bg) in [('background', c.background), ('surface', c.surface), ('pill', c.pillBackground(s))])
          ('${s}Text on $bgName', c.severityText(s), bg),
    ];
    for (final (label, fg, bg) in text) {
      test('$name: $label passes AA (4.5:1)', () {
        expect(contrastRatio(fg, bg), greaterThanOrEqualTo(4.5));
      });
    }
    final glyphs = <(String, Color, Color)>[
      ('amber glyph on amberBackground', c.amber, c.amberBackground),
      ('critical glyph on failedBackground', c.critical, c.failedBackground),
      ('ok glyph on fixBackground', c.ok, c.fixBackground),
      ('tint icon on surface', c.tint, c.surface),
    ];
    for (final (label, fg, bg) in glyphs) {
      test('$name: $label passes 3:1', () => expect(contrastRatio(fg, bg), greaterThanOrEqualTo(3.0)));
    }
  }
}
```

`test/core/theme_test.dart` (replaces the old dark-seed tests):

```dart
test('light and Graphite roles carry the spec hex values', () {
  const l = VsColors.light, d = VsColors.dark;
  expect([l.background, l.surface, l.separator, l.label, l.secondaryLabel, l.tertiaryLabel, l.tint,
      l.codeBackground, l.codeText, l.fixBackground, l.fixText, l.glassFill, l.glassHairline], const [
    Color(0xFFF2F2F7), Color(0xFFFFFFFF), Color(0x1F3C3C43), Color(0xFF1C1C1E), Color(0xFF6D6D72),
    Color(0xFF8E8E93), Color(0xFF0A7CFF), Color(0xFF1C1C1E), Color(0xFFF2F2F7), Color(0xFFE8F7EE),
    Color(0xFF1B7A3D), Color(0x8CFFFFFF), Color(0xBFFFFFFF)]);
  expect([d.background, d.surface, d.separator, d.label, d.secondaryLabel, d.tertiaryLabel, d.tint,
      d.codeBackground, d.codeText, d.fixBackground, d.fixText, d.glassFill, d.glassHairline], const [
    Color(0xFF141416), Color(0xFF1F1F23), Color(0x14FFFFFF), Color(0xFFECECF1), Color(0xFFA9A9B3),
    Color(0xFF7D7D87), Color(0xFF6FA8FF), Color(0xFF0F0F11), Color(0xFFE3E3EA), Color(0xFF173125),
    Color(0xFF7BD49A), Color(0x8C28282E), Color(0x1FFFFFFF)]);
  expect([l.critical, l.high, l.medium, l.low, l.info], const [Color(0xFFD70015), Color(0xFFE8590C),
      Color(0xFFC98A00), Color(0xFF3A7BD5), Color(0xFF8E8E93)]);
  expect([d.critical, d.high, d.medium, d.low, d.info], const [Color(0xFFEF6B6B), Color(0xFFF0995C),
      Color(0xFFE0C264), Color(0xFF78AEF5), Color(0xFF8D8D96)]);
  expect([l.amber, l.amberBackground, l.failedBackground, d.amber, d.amberBackground, d.failedBackground],
      const [Color(0xFFB7791F), Color(0xFFFFF4DC), Color(0xFFFFE5E5), Color(0xFFE0C264), Color(0xFF3A3217), Color(0xFF3D1C1C)]);
  expect(l.ok, l.fixText);
  expect(l.failed, l.critical);
});

test('AA text roles (plan decision 1)', () {
  expect([VsColors.light.tintText, VsColors.light.tintFill, VsColors.light.onTint, VsColors.light.tertiaryText,
      VsColors.light.amberText, VsColors.light.criticalText, VsColors.light.highText, VsColors.light.mediumText,
      VsColors.light.lowText, VsColors.light.infoText], const [Color(0xFF0869D9), Color(0xFF0971E8),
      Color(0xFFFFFFFF), Color(0xFF6D6D71), Color(0xFF946219), Color(0xFFCE0014), Color(0xFFB74609),
      Color(0xFF916300), Color(0xFF326BB9), Color(0xFF6C6C70)]);
  expect([VsColors.dark.tintText, VsColors.dark.tintFill, VsColors.dark.onTint, VsColors.dark.tertiaryText,
      VsColors.dark.amberText, VsColors.dark.infoText], const [Color(0xFF6FA8FF), Color(0xFF6FA8FF),
      Color(0xFF141416), Color(0xFF878791), Color(0xFFE0C264), Color(0xFF94949C)]);
});

test('type ramp: only 22/17/14/13/12, negative tracking on headings only', () {
  expect([VsText.title.fontSize, VsText.title.fontWeight], [22, FontWeight.w700]);
  expect([VsText.heading.fontSize, VsText.heading.fontWeight], [17, FontWeight.w600]);
  expect([VsText.body.fontSize, VsText.secondary.fontSize, VsText.caption.fontSize], [14, 13, 12]);
  expect(VsText.caption.fontWeight, FontWeight.w500);
  expect(VsText.groupLabel.fontWeight, FontWeight.w600);
  expect(VsText.groupLabel.letterSpacing, closeTo(0.72, 1e-9)); // .06em at 12 px
  expect(VsText.title.letterSpacing!, inInclusiveRange(-0.66, -0.22)); // −0.01..−0.03em
  expect(VsText.heading.letterSpacing!, inInclusiveRange(-0.51, -0.17));
  expect(VsText.body.letterSpacing ?? 0, 0);
  for (final b in Brightness.values) {
    final t = buildTheme(b).textTheme;
    for (final s in [t.displayLarge, t.displayMedium, t.displaySmall, t.headlineLarge, t.headlineMedium,
        t.headlineSmall, t.titleLarge, t.titleMedium, t.titleSmall, t.bodyLarge, t.bodyMedium, t.bodySmall,
        t.labelLarge, t.labelMedium, t.labelSmall]) {
      expect(const {22.0, 17.0, 14.0, 13.0, 12.0}, contains(s!.fontSize));
      expect(s.fontFamily, 'Inter');
    }
  }
});

test('buildTheme wires the roles per brightness', () {
  final light = buildTheme(), dark = buildTheme(Brightness.dark);
  expect(light.extension<VsColors>(), VsColors.light);
  expect(dark.extension<VsColors>(), VsColors.dark);
  expect(light.scaffoldBackgroundColor, const Color(0xFFF2F2F7));
  expect(dark.scaffoldBackgroundColor, const Color(0xFF141416));
  expect(light.colorScheme.primary, VsColors.light.tintFill);
  expect(light.colorScheme.onPrimary, VsColors.light.onTint);
  expect(dark.colorScheme.surface, const Color(0xFF1F1F23));
  expect(VsShapes.ease, const Cubic(0.2, 0.8, 0.2, 1.0));
});
```

`test/core/appearance_test.dart`:

```dart
test('settings values map to ThemeMode and GlassLevel with safe defaults', () {
  expect([themeModeFrom('system'), themeModeFrom('light'), themeModeFrom('dark'), themeModeFrom('neon'), themeModeFrom(null)],
      [ThemeMode.system, ThemeMode.light, ThemeMode.dark, ThemeMode.system, ThemeMode.system]);
  expect([glassLevelFrom('off'), glassLevelFrom('floating'), glassLevelFrom('everywhere'), glassLevelFrom('x')],
      [GlassLevel.off, GlassLevel.floating, GlassLevel.everywhere, GlassLevel.floating]);
  expect(themeModeValue(ThemeMode.dark), 'dark');
  expect(glassLevelValue(GlassLevel.everywhere), 'everywhere');
});

testWidgets('the app follows settings.theme', (tester) async {
  Brightness? seen;
  final router = GoRouter(routes: [GoRoute(path: '/', builder: (c, _) {
    seen = Theme.of(c).brightness;
    return const SizedBox();
  })]);
  await tester.pumpWidget(ProviderScope(
    overrides: [settingsProvider.overrideWith((ref) async => fakeSettings(theme: 'dark'))],
    child: VibeScanApp(router: router)));
  await tester.pump();
  await tester.pump();
  expect(seen, Brightness.dark);
});

testWidgets('settings failure falls back to the system theme', (tester) async {
  tester.platformDispatcher.platformBrightnessTestValue = Brightness.light;
  addTearDown(tester.platformDispatcher.clearPlatformBrightnessTestValue);
  Brightness? seen;
  final router = GoRouter(routes: [GoRoute(path: '/', builder: (c, _) {
    seen = Theme.of(c).brightness;
    return const SizedBox();
  })]);
  await tester.pumpWidget(ProviderScope(retry: (_, _) => null,
    overrides: [settingsProvider.overrideWith((ref) async => throw const ApiException(500, 'x', 'down', ''))],
    child: VibeScanApp(router: router)));
  await tester.pump();
  await tester.pump();
  expect(seen, Brightness.light);
});
```

Append to `test/core/models_test.dart`:

```dart
test('AppSettings reads and writes the appearance fields', () {
  final s = AppSettings.fromJson({'theme': 'dark', 'glass': 'everywhere', 'display_name': 'Ali'});
  expect([s.theme, s.glass, s.displayName], ['dark', 'everywhere', 'Ali']);
  final d = AppSettings.fromJson(const {});
  expect([d.theme, d.glass, d.displayName], ['system', 'floating', '']);
  expect(s.toJson(), containsPair('display_name', 'Ali'));
});
```

- [ ] **Step 2: Add compiling stubs, commit RED, run the CI loop**

Stubs: every Produces signature, returning `throw UnimplementedError('DF-01')`; `VsColors.light/dark` with all fields `Color(0)`. Commit `test(frontend): DF-01 theme roles, contrast and appearance tests (RED)`.
Expected: Test step FAIL — `contrast_test.dart`, `theme_test.dart`, `appearance_test.dart` and the AppSettings test fail; format and analyze pass.

- [ ] **Step 3: Implement the role table and theme**

`vs_colors.dart`: the values asserted above (tests are the table). `contrast.dart`: WCAG 2.x relative luminance — for each sRGB channel `c = channel8bit / 255`, `lin = c <= 0.03928 ? c / 12.92 : pow((c + 0.055) / 1.055, 2.4)`; `L = 0.2126 R + 0.7152 G + 0.0722 B` (ignore alpha); `contrastRatio = (max(L1, L2) + 0.05) / (min(L1, L2) + 0.05)`. Read channels with `(color.r * 255).round()` etc. `vs_text.dart`: Inter; title 22/700 letterSpacing −0.44, heading 17/600 −0.17, body 14/400, secondary 13/400, caption 12/500, groupLabel 12/600 letterSpacing 0.72 (uppercase is applied by the widget, `text.toUpperCase()`); `textThemeFor` maps display*/headline*/titleLarge → title, titleMedium/titleSmall → heading, bodyLarge/bodyMedium/labelLarge → body, bodySmall → secondary, labelMedium/labelSmall → caption, colouring with `label`/`secondaryLabel`. `buildTheme`: `ColorScheme(brightness, primary: tintFill, onPrimary: onTint, secondary: tint, onSecondary: onTint, error: critical, onError: Colors.white for light / background for dark, surface: surface, onSurface: label, onSurfaceVariant: secondaryLabel, outline: tertiaryLabel, outlineVariant: separator, surfaceContainer*: surface, surfaceContainerHighest: background)`, `scaffoldBackgroundColor: background`, `fontFamily: 'Inter'`, `extensions: [vs, SeverityColors(critical: vs.critical, …)]`, `cardTheme` radius 14 / elevation 0 / color surface, `dividerTheme` color separator thickness 1, `popupMenuTheme`/`menuTheme` color `glassFill` (decision 11), `snackBarTheme` floating, `materialTapTargetSize: MaterialTapTargetSize.padded`. `appearance.dart` + `platform_prefs*.dart` per Interfaces. `VibeScanApp`: `theme: buildTheme(Brightness.light)`, `darkTheme: buildTheme(Brightness.dark)`, `themeMode: ref.watch(appearanceProvider).themeMode`. `harness.dart` per the shared harness signatures.

- [ ] **Step 4: Commit GREEN and run the CI loop**

Commit `feat(frontend): DF-01 semantic colour roles, type ramp, appearance settings`.
Expected: GREEN (every `frontend` step success).

### Task DF-02: Sonar logo — source SVG, `SonarMark` widget, CI-rendered icons, splash, lockup

**Files:**
- Create: `frontend/assets/brand/sonar.svg` (spec §12.9 verbatim), `frontend/lib/core/brand/sonar_mark.dart`, `frontend/web/favicon.svg`, `frontend/web/icons/favicon-16.png` (placeholder copy of `favicon.png`; CI-rendered in DF-14), `frontend/test/brand/sonar_mark_test.dart`, `frontend/test/brand/render_icons_test.dart`, `frontend/test/brand/web_shell_test.dart`
- Modify: `frontend/web/index.html` (icons, splash), `frontend/web/manifest.json` (`background_color` `#F2F2F7`, `theme_color` `#0A7CFF`), `frontend/lib/features/shell/app_shell.dart` (rail `leading` → lockup), `frontend/lib/features/dashboard/dashboard_page.dart` (`_StatusAvatar` running → `SonarMark`), `frontend/lib/features/scan_progress/scan_page.dart` (Lottie `errorBuilder` → `SonarMark`)

**Interfaces:**
- Consumes: `VsColors.of(context).separator`, `VsText.heading`.
- Produces (`lib/core/brand/sonar_mark.dart`):
  - `typedef SonarArc = ({Offset start, Offset end, double radius});` `const List<SonarArc> kSonarArcs` ordered near → far: `(Offset(26, 38), Offset(38, 38), 8)`, `(Offset(20, 30), Offset(44, 30), 16)`, `(Offset(14, 22), Offset(50, 22), 24)`; `const double kSonarStroke = 5.5`; `const Offset kSonarDot = Offset(32, 50)`; `const double kSonarDotRadius = 4.5` (64-unit viewBox).
  - `@immutable class SonarTone { const SonarTone({required this.near, required this.far}); static const light = SonarTone(near: Color(0xFF0C9A86), far: Color(0xFF8DD3C8)); static const dark = SonarTone(near: Color(0xFF7FE0D0), far: Color(0xFF3F8F84)); static const onGradient = SonarTone(near: Color(0xFFFFFFFF), far: Color(0xFFFFFFFF)); static SonarTone of(BuildContext c); }` (by `Theme.of(c).brightness`).
  - `List<double> sonarLitFractions(double progress)` → `[near, middle, far]`, each `clamp((progress - i / 3) * 3, 0, 1)` with progress clamped to 0..1.
  - `class SonarPainter extends CustomPainter { SonarPainter({required this.tone, required this.unlit, this.progress = 1.0, this.dotScale = 1.0}); }` — scales the 64-unit geometry to `size.shortestSide`; each arc: `Path()..moveTo(start)..arcToPoint(end, radius: Radius.circular(r), clockwise: false)` (SVG sweep-flag 0), round caps; unlit arc in `unlit`, then the lit fraction extracted with `computeMetrics().first.extractPath(0, length * f)` in its tone (near arc = `tone.near`, middle/far = `tone.far`); dot fill = `Color.lerp(unlit, tone.near, fractions[0])`, radius × `dotScale`. No transparency is used to lighten arcs (spec §4.5).
  - `class SonarMark extends StatelessWidget { const SonarMark({super.key, this.size = 28, this.progress = 1.0, this.tone, this.dotScale = 1.0, this.semanticLabel = 'VibeScan'}); }` — `tone` defaults to `SonarTone.of(context)`, `unlit` = `VsColors.of(context).separator`; wraps in `Semantics(label: semanticLabel, image: true)`.
  - `const List<Color> kAppIconGradient = [Color(0xFF0FB5A0), Color(0xFF0A7CFF)];` `void paintAppIcon(Canvas canvas, double size, {bool maskable = false})` — gradient top-left → bottom-right; rounded tile radius `size * 22 / 96` (maskable: full-bleed square); white mark (`SonarTone.onGradient`, progress 1) in a centred box of `size * 0.62` (maskable `size * 0.5`). `class SonarAppIcon extends StatelessWidget { const SonarAppIcon({super.key, this.size = 96, this.maskable = false}); }` paints with it.
  - Rail lockup (until DF-04 replaces the rail): `Row(SonarMark(size: 28), SizedBox(width: 8), Text('VibeScan', style: VsText.heading))`.

- [ ] **Step 1: Write the failing tests**

`test/brand/sonar_mark_test.dart`:

```dart
Future<Uint8List> paintMark(WidgetTester tester, {required double progress}) async {
  return (await tester.runAsync(() async {
    final rec = ui.PictureRecorder();
    SonarPainter(tone: SonarTone.light, unlit: const Color(0xFF999999), progress: progress)
        .paint(Canvas(rec), const Size(64, 64));
    final img = await rec.endRecording().toImage(64, 64);
    return (await img.toByteData(format: ui.ImageByteFormat.rawRgba))!.buffer.asUint8List();
  }))!;
}
Color px(Uint8List b, int x, int y) {
  final i = (y * 64 + x) * 4;
  return Color.fromARGB(b[i + 3], b[i], b[i + 1], b[i + 2]);
}

test('fill order: near 0–33 %, middle 33–66 %, far 66–100 %', () {
  expect(sonarLitFractions(0), [0, 0, 0]);
  expect(sonarLitFractions(1 / 3)[0], closeTo(1, 1e-9));
  expect(sonarLitFractions(1 / 3).sublist(1), [0, 0]);
  final half = sonarLitFractions(0.5);
  expect(half[0], 1);
  expect(half[1], closeTo(0.5, 1e-9));
  expect(half[2], 0);
  expect(sonarLitFractions(1), [1, 1, 1]);
  expect(sonarLitFractions(-3), [0, 0, 0]);
  expect(sonarLitFractions(7), [1, 1, 1]);
});

testWidgets('full mark paints near arc + dot in full teal and outer arcs opaque light teal', (tester) async {
  final b = await paintMark(tester, progress: 1);
  expect(px(b, 32, 50), const Color(0xFF0C9A86)); // dot
  expect(px(b, 32, 41), const Color(0xFF0C9A86)); // near arc bottom (y 40.7)
  expect(px(b, 32, 35), const Color(0xFF8DD3C8)); // middle arc bottom (y 35.4), opaque
  expect(px(b, 32, 30), const Color(0xFF8DD3C8)); // far arc bottom (y 30.1)
  expect(px(b, 2, 2).a, 0);                        // background untouched
});

testWidgets('progress 0 paints every arc and the dot unlit', (tester) async {
  final b = await paintMark(tester, progress: 0);
  for (final (x, y) in [(32, 50), (32, 41), (32, 35), (32, 30)]) {
    expect(px(b, x, y), const Color(0xFF999999));
  }
});

test('assets/brand/sonar.svg is the spec source', () {
  final svg = File('assets/brand/sonar.svg').readAsStringSync();
  expect(svg, contains('viewBox="0 0 64 64"'));
  expect(svg, contains('<path d="M14 22 A24 24 0 0 0 50 22"'));
  expect(svg, contains('<path d="M20 30 A16 16 0 0 0 44 30"'));
  expect(svg, contains('<path d="M26 38 A8 8 0 0 0 38 38"'));
  expect(svg, contains('<circle cx="32" cy="50" r="4.5"'));
  expect(svg, isNot(contains('opacity')));
});

test('no Icons.radar placeholder is left in lib/', () {
  final hits = Directory('lib').listSync(recursive: true).whereType<File>()
      .where((f) => f.readAsStringSync().contains('Icons.radar')).map((f) => f.path);
  expect(hits, isEmpty);
});
```

`test/brand/render_icons_test.dart` — renders the web icons; writes them only on CI:

```dart
const outputs = <(String, int, bool)>[
  ('web/favicon.png', 32, false), ('web/icons/favicon-16.png', 16, false), ('web/icons/Icon-192.png', 192, false), ('web/icons/Icon-512.png', 512, false),
  ('web/icons/Icon-maskable-192.png', 192, true), ('web/icons/Icon-maskable-512.png', 512, true),
];
for (final (path, size, maskable) in outputs) {
  testWidgets('renders $path ($size px${maskable ? ', maskable' : ''})', (tester) async {
    final (png, rgba) = (await tester.runAsync(() async {
      final rec = ui.PictureRecorder();
      paintAppIcon(Canvas(rec), size.toDouble(), maskable: maskable);
      final img = await rec.endRecording().toImage(size, size);
      final png = (await img.toByteData(format: ui.ImageByteFormat.png))!.buffer.asUint8List();
      final raw = (await img.toByteData(format: ui.ImageByteFormat.rawRgba))!.buffer.asUint8List();
      return (png, raw);
    }))!;
    expect(png.sublist(0, 4), [137, 80, 78, 71]);
    int alphaAt(int x, int y) => rgba[(y * size + x) * 4 + 3];
    expect(alphaAt(0, 0), maskable ? 255 : 0);          // rounded tile has transparent corners
    if (size >= 192) { // the 32 px dot is under 3 px wide, so only its alpha is checked there
      final dotY = (size * (maskable ? 0.25 + 0.5 * 50 / 64 : 0.19 + 0.62 * 50 / 64)).floor();
      final i = (dotY * size + size ~/ 2) * 4;
      expect(rgba.sublist(i, i + 4), [255, 255, 255, 255]); // white probe dot
    }
    if (Platform.environment['CI'] == 'true') File(path).writeAsBytesSync(png); // copied into build/web
  });
}
```

`test/brand/web_shell_test.dart`:

```dart
test('index.html: SVG + PNG favicons, inline Sonar splash, no inline script, no outbound host', () {
  final html = File('web/index.html').readAsStringSync();
  expect(html, contains('<link rel="icon" type="image/svg+xml" href="favicon.svg">'));
  expect(html, contains('<link rel="icon" type="image/png" sizes="32x32" href="favicon.png">'));
  expect(html, contains('<link rel="icon" type="image/png" sizes="16x16" href="icons/favicon-16.png">'));
  expect(html, contains('<meta name="color-scheme" content="light dark">'));
  expect(html, contains('M14 22 A24 24 0 0 0 50 22'));
  expect(html, contains('prefers-reduced-motion'));
  expect(RegExp(r'<script').allMatches(html).length, 1);
  expect(html, contains('<script src="flutter_bootstrap.js" async></script>'));
  final hosts = RegExp(r'https?://[^"\s)]+').allMatches(html).map((m) => m[0]).toSet();
  expect(hosts, everyElement('http://www.w3.org/2000/svg'));
  final fav = File('web/favicon.svg').readAsStringSync();
  expect(fav, contains('#0C9A86'));
  expect(fav, contains('@media (prefers-color-scheme: dark)'));
});
```

- [ ] **Step 2: Stubs, RED commit, CI loop**

Stubs: `sonarLitFractions` returns `[0, 0, 0]`; `SonarPainter.paint` and `paintAppIcon` paint nothing; `assets/brand/sonar.svg` not yet created; index.html unchanged. Commit `test(frontend): DF-02 Sonar mark, icons and web shell tests (RED)`.
Expected: Test step FAIL in the three new files (and the `Icons.radar` scan, 3 hits).

- [ ] **Step 3: Implement**

`sonar.svg` = the §12.9 block verbatim. `favicon.svg`: the bare two-tone mark on a transparent 64 box using classes, `<style>.near{stroke:#0C9A86}.dot{fill:#0C9A86}.far{stroke:#8DD3C8}@media (prefers-color-scheme: dark){.near{stroke:#7FE0D0}.dot{fill:#7FE0D0}.far{stroke:#3F8F84}}</style>` (no opacity anywhere; the PNG favicon is the gradient tile, decision 8). `index.html`: icon links as tested; `html,body` background `#F2F2F7` / text `#1C1C1E`, under `@media (prefers-color-scheme: dark)` `#141416` / `#ECECF1`; `#splash` contains an inline 96 px `<svg viewBox="0 0 64 64" aria-hidden="true">` with the three paths (`class="arc a1|a2|a3"`) and the dot; CSS keyframes cycle each arc's `stroke` from `#D9D9DE` (dark `#2A2A30`) to its tone with 0.4 s staggered delays; `@media (prefers-reduced-motion: reduce) { .arc { animation: none; } }`; caption "Starting VibeScan…". Lockup, avatar and error-builder replacements per Interfaces. The committed PNGs in `web/` are replaced in Step 5 from the GREEN run's artifact (decision 8).

- [ ] **Step 4: GREEN commit, CI loop**

Commit `feat(frontend): DF-02 Sonar logo, favicon, splash and rail lockup`. Expected: GREEN; the log shows the six `renders web/...` tests passing.

- [ ] **Step 5: Commit the CI-rendered icons from that run's `web-build` artifact**

```bash
D="<your session scratchpad>/df02-web"; rm -rf "$D"; mkdir -p "$D"
gh run download <green run id> --repo muhammadumer-waheed/vibescan -n web-build -D "$D"
cp "$D/favicon.png" "$REPO/frontend/web/favicon.png"
cp "$D/icons/favicon-16.png" "$D/icons/Icon-192.png" "$D/icons/Icon-512.png" "$D/icons/Icon-maskable-192.png" "$D/icons/Icon-maskable-512.png" "$REPO/frontend/web/icons/"
file "$REPO/frontend/web/favicon.png" "$REPO/frontend/web/icons/"*.png    # 32x32, 16x16, 192x192, 512x512 RGBA PNGs
git -C "$REPO" add frontend/web/favicon.png frontend/web/icons
git -C "$REPO" commit -m "build(frontend): DF-02 commit CI-rendered Sonar icons"
```

Run the CI loop. Expected: GREEN (the test re-renders the same bytes; `git status` in CI is not checked, so the push run cannot drift).

### Task DF-03: Status vocabulary (`ScanState`, labels, reasons, coverage copy, `StatusTile`, `StatusLabel`)

**Files:**
- Create: `frontend/lib/core/status.dart`, `frontend/test/core/status_test.dart`, `frontend/test/core/status_widgets_test.dart`
- Modify: `frontend/lib/core/models.dart` (`RiskSummary.byStatus`, `RiskSummary.coverageReasons`, `RiskSummary.filesScanned`, `ScanSummary.projectId`, `ScanSummary.projectName`, `incompleteReason`), `frontend/lib/core/format.dart` (`kFindingStatuses` gains `'fixed'` after `'confirmed'`; `statusLabel`: `'fixed' → 'Fixed'`, `'false_positive' → 'Not an issue'`), `frontend/test/support/fakes.dart` (`fakeSummary({…, Map<String, String> coverageReasons = const {}, Map<String, int> byStatus = const {}, int? filesScanned})`, `fakeScan({…, String? projectId = 'p1', String? projectName = 'app'})`), `frontend/test/core/models_test.dart`, `frontend/test/core/format_test.dart`

**Interfaces:**
- Consumes: `VsColors` (DF-01), `SonarMark` (DF-02), `ScanSummary`, `RiskSummary`, `escapeControlChars`.
- Produces (`lib/core/status.dart`):
  - `enum ScanState { issues, clean, nothingScanned, failed, cancelled, running }`
  - `ScanState scanStateOf(ScanSummary scan)` — `queued|running` → running; `failed` → failed; `cancelled` → cancelled; `done`: `summary == null || summary.isIncomplete` → nothingScanned; else `openCount(summary) > 0` → issues, else clean (decision 2); any other status → failed. `int openCount(RiskSummary s)` = `byStatus['open'] + byStatus['confirmed']` (missing keys 0), or `total` when `byStatus` is empty (legacy).
  - `const List<String> kCoverageReasonCodes` = `['no_detector', 'scanner_unavailable', 'no_python_files', 'all_files_skipped', 'no_output', 'not_applicable', 'targeted_excluded']`; `const Map<String, String> kCoverageReasonCopy` (addendum table verbatim); `String coverageReasonCopy(String code)` (unknown → `escapeControlChars(code)`).
  - `String scanStateLabel(ScanSummary scan)` — issues with `open == total`: `'2 issues · 1 medium, 1 low'` (non-zero `bySeverity` in `kSeverityOrder`); issues with some handled: `'<open> issue(s) · <total − open> handled'`; clean: `'Clean'` (total 0) or `'Clean · <total> handled'`; `'Nothing scanned'`, `'Failed'`, `'Cancelled'`, `'Scanning · <pct> %'`; `String? scanStateReason(ScanSummary scan)` (nothingScanned → `scan.incompleteReason ?? 'No category could run, so nothing was checked.'`; failed → escaped `error` or `'The scan stopped with an error.'`; else null); `String failureHint(ScanSummary scan)` (moved verbatim from `ScanFailureCard.hintFor`, which now delegates).
  - `String? coverageFooter(ScanSummary scan)` (decision 6; with empty `coverageReasons` it returns the legacy `coverageText(scan.coverage)` moved here from `findings_page.dart`, which now imports it — `'Coverage: 1 skipped, 1 n/a'` — and null when coverage is empty too); `String? checksRanText(ScanSummary scan)` (`'<ran> of <all> checks ran'`, ran = coverage values `ran|partial`; null when coverage is null or empty).
  - `Color gradeColor(VsColors c, String grade)` (A → `ok`, B → `low`, C → `medium`, D → `high`, else `critical`) and `Color gradeTextColor(VsColors c, String grade)` (A → `fixText`, others the matching `*Text`).
  - `class StatusTile extends StatelessWidget { const StatusTile({super.key, required this.state, this.grade, this.progressPct = 0, this.size = 40}); factory StatusTile.forScan(ScanSummary scan, {Key? key, double size = 40}); }` — issues: grade letter (`gradeTextColor`) on `alphaBlend(gradeColor @ 0.12, surface)` (no grade → `!`); clean: `Icons.check_rounded` `ok` on `fixBackground`; nothingScanned: `!` `amberText` on `amberBackground`; failed: `Icons.close_rounded` `critical` on `failedBackground`; cancelled: `Icons.stop_rounded` `secondaryLabel` on `alphaBlend(separator, surface)`; running: `SonarMark(size: size * 0.7, progress: pct / 100)`. Radius 10. `Semantics(label:)` = `'Grade B'` / `'Clean'` / `'Nothing scanned'` / `'Failed'` / `'Cancelled'` / `'Scanning 42 percent'`.
  - `class StatusLabel extends StatelessWidget { const StatusLabel({super.key, required this.scan, this.showReason = true}); }` — `scanStateLabel` in `VsText.body`; when `showReason` and `scanStateReason` non-null, a second line in `VsText.secondary` coloured `amberText` (nothingScanned) or `criticalText` (failed).
  - `RiskSummary.byStatus` (`Map<String, int>`, from `by_status`), `RiskSummary.coverageReasons` (`Map<String, String>`, from `coverage_reasons`), `RiskSummary.filesScanned` (`int?`, from `files_scanned`, null when absent); `ScanSummary.projectId`/`projectName` (`String?`, from `project_id`/`project_name`).
  - `ScanSummary.incompleteReason` (cross-plan ruling: codes first): null unless `summary.isIncomplete`; if `coverageReasons` is non-empty → among categories whose `coverage` is `skipped` (all reason keys when coverage is null or none is skipped) the most common reason code, ties broken by `kCoverageReasonCodes` order, as `coverageReasonCopy`; else the first `scannerErrors` entry (escaped); else the previous `kNoSourceFilesReason`/`kNoDetectorReason` logic.

- [ ] **Step 1: Write the failing tests**

`test/core/status_test.dart`:

```dart
ScanSummary done(RiskSummary? s, {Map<String, String> coverage = const {'injection': 'ran'}}) =>
    fakeScan(status: 'done', phase: 'done', progress: 100, summary: s, coverage: coverage);

test('scanStateOf covers every state', () {
  expect(scanStateOf(fakeScan(status: 'queued')), ScanState.running);
  expect(scanStateOf(fakeScan(status: 'running')), ScanState.running);
  expect(scanStateOf(fakeScan(status: 'failed', error: 'boom')), ScanState.failed);
  expect(scanStateOf(fakeScan(status: 'cancelled')), ScanState.cancelled);
  expect(scanStateOf(fakeScan(status: 'exploded')), ScanState.failed);
  expect(scanStateOf(done(fakeSummary(total: 3))), ScanState.issues); // legacy: no by_status → all open
  expect(scanStateOf(done(fakeSummary(total: 3, byStatus: const {'open': 1, 'fixed': 2}))), ScanState.issues);
  expect(scanStateOf(done(fakeSummary(total: 3, byStatus: const {'confirmed': 1, 'false_positive': 2}))), ScanState.issues);
  expect(scanStateOf(done(fakeSummary(total: 3, byStatus: const {'open': 0, 'fixed': 2, 'dismissed': 1}))), ScanState.clean);
  expect(scanStateOf(done(fakeSummary(grade: 'A', risk: 0, total: 0, bySeverity: const {}))), ScanState.clean);
  expect(scanStateOf(done(fakeSummary(grade: null, incomplete: true, total: 0))), ScanState.nothingScanned);
  expect(scanStateOf(done(fakeSummary(grade: null, incomplete: false, total: 0))), ScanState.nothingScanned);
  expect(scanStateOf(done(null)), ScanState.nothingScanned);
});

test('labels', () {
  expect(scanStateLabel(done(fakeSummary(total: 2, bySeverity: const {'medium': 1, 'low': 1}))), '2 issues · 1 medium, 1 low');
  expect(scanStateLabel(done(fakeSummary(total: 1, bySeverity: const {'high': 1}))), '1 issue · 1 high');
  expect(scanStateLabel(done(fakeSummary(grade: 'A', total: 0, bySeverity: const {}))), 'Clean');
  expect(scanStateLabel(done(fakeSummary(total: 3, byStatus: const {'fixed': 2, 'false_positive': 1}))), 'Clean · 3 handled');
  expect(scanStateLabel(done(fakeSummary(total: 3, byStatus: const {'open': 1, 'fixed': 2}))), '1 issue · 2 handled');
  expect(scanStateLabel(done(fakeSummary(grade: null, incomplete: true, total: 0))), 'Nothing scanned');
  expect(scanStateLabel(fakeScan(status: 'failed')), 'Failed');
  expect(scanStateLabel(fakeScan(status: 'cancelled')), 'Cancelled');
  expect(scanStateLabel(fakeScan(status: 'running', progress: 42)), 'Scanning · 42 %');
});

test('coverage reason copy is the addendum table', () {
  expect(kCoverageReasonCopy, const {
    'no_detector': 'no detector yet',
    'scanner_unavailable': 'Bandit unavailable — run setup again',
    'no_python_files': 'no Python files found',
    'all_files_skipped': 'every Python file was skipped',
    'no_output': 'the scanner produced no output',
    'not_applicable': 'not applicable to uploads',
    'targeted_excluded': 'not selected',
  });
  expect(coverageReasonCopy('weird\u202E'), 'weird\\u202E');
});

test('incompleteReason: reason code first, scanner error only without a code, ties by code order', () {
  const cov = {'injection': 'skipped', 'jwt': 'skipped', 'mfa': 'skipped', 'email_auth': 'n/a'};
  final common = done(fakeSummary(grade: null, incomplete: true, total: 0, coverageReasons: const {
    'injection': 'no_python_files', 'jwt': 'no_python_files', 'mfa': 'no_detector', 'email_auth': 'not_applicable'}), coverage: cov);
  expect(common.incompleteReason, 'no Python files found');
  final errored = done(fakeSummary(grade: null, incomplete: true, total: 0, scannerErrors: const ['Bandit crashed\u202E'],
      coverageReasons: const {'injection': 'scanner_unavailable'}), coverage: cov);
  expect(errored.incompleteReason, 'Bandit unavailable — run setup again'); // the code wins over the error
  final errorOnly = done(fakeSummary(grade: null, incomplete: true, total: 0, scannerErrors: const ['Bandit crashed\u202E']), coverage: cov);
  expect(errorOnly.incompleteReason, 'Bandit crashed\\u202E');
  final tie = done(fakeSummary(grade: null, incomplete: true, total: 0,
      coverageReasons: const {'injection': 'scanner_unavailable', 'jwt': 'no_detector'}), coverage: cov);
  expect(tie.incompleteReason, 'no detector yet');
  expect(done(fakeSummary(total: 3)).incompleteReason, isNull);
});

test('legacy summary without coverage_reasons falls back (Review Focus 5)', () {
  final legacy = done(fakeSummary(grade: null, incomplete: true, total: 0),
      coverage: const {'injection': 'skipped', 'email_auth': 'n/a'});
  expect(legacy.incompleteReason, kNoSourceFilesReason);
  expect(scanStateOf(legacy), ScanState.nothingScanned);
  expect(coverageFooter(legacy), 'Coverage: 1 skipped, 1 n/a');
  expect(ScanSummary.fromJson(scanJson(status: 'done')).projectId, isNull);
});

test('coverage footer and checks-ran text', () {
  final s = done(fakeSummary(total: 0, grade: 'A', coverageReasons: const {
    'rate_limit': 'no_detector', 'mfa': 'no_detector', 'api_auth': 'no_detector', 'email_auth': 'not_applicable'}),
    coverage: {for (final id in kCategoryIds) id: const {'rate_limit', 'mfa', 'api_auth'}.contains(id) ? 'skipped' : id == 'email_auth' ? 'n/a' : 'ran'});
  expect(coverageFooter(s), '3 checks skipped (no detector yet) · 1 check skipped (not applicable to uploads)');
  expect(checksRanText(s), '8 of 12 checks ran');
  expect(checksRanText(fakeScan(status: 'done', coverage: const {})), isNull);
});
```

`test/core/status_widgets_test.dart` (pump inside `MaterialApp(theme: buildTheme(), home: Scaffold(body: …)))`):

```dart
testWidgets('nothing-scanned tile is amber "!" with its reason, never a tick', (tester) async {
  final scan = fakeScan(status: 'done', summary: fakeSummary(grade: null, incomplete: true, total: 0,
      coverageReasons: const {'injection': 'no_python_files'}), coverage: const {'injection': 'skipped'});
  await tester.pumpWidget(host(Column(children: [StatusTile.forScan(scan), StatusLabel(scan: scan)])));
  expect(find.text('!'), findsOneWidget);
  expect(find.byIcon(Icons.check_rounded), findsNothing);
  expect(find.bySemanticsLabel('Nothing scanned'), findsOneWidget);
  expect(find.text('Nothing scanned'), findsOneWidget);
  expect(find.text('no Python files found'), findsOneWidget);
  final glyph = tester.widget<Text>(find.text('!'));
  expect(glyph.style!.color, VsColors.light.amberText);
});

testWidgets('issues tile shows the grade letter; clean shows a tick and "Clean"', (tester) async {
  await tester.pumpWidget(host(Column(children: [
    StatusTile.forScan(fakeScan(status: 'done', summary: fakeSummary(grade: 'D', total: 4))),
    StatusTile.forScan(fakeScan(status: 'done', summary: fakeSummary(grade: 'A', total: 0, bySeverity: const {}))),
  ])));
  expect(find.text('D'), findsOneWidget);
  expect(find.bySemanticsLabel('Grade D'), findsOneWidget);
  expect(find.byIcon(Icons.check_rounded), findsOneWidget);
  expect(find.bySemanticsLabel('Clean'), findsOneWidget);
});

testWidgets('failed label shows the escaped error inline', (tester) async {
  await tester.pumpWidget(host(StatusLabel(scan: fakeScan(status: 'failed', error: 'bad zip\u202E'))));
  expect(find.text('Failed'), findsOneWidget);
  expect(find.text('bad zip\\u202E'), findsOneWidget);
});
```

Append to `format_test.dart`: `expect(statusLabel('fixed'), 'Fixed'); expect(statusLabel('false_positive'), 'Not an issue'); expect(kFindingStatuses, ['open', 'confirmed', 'fixed', 'false_positive', 'accepted_risk', 'dismissed']);` and to `models_test.dart`: `RiskSummary.fromJson({'by_status': {'open': 2, 'fixed': 1}, 'coverage_reasons': {'mfa': 'no_detector'}, 'files_scanned': 23})` reads both maps and `filesScanned == 23` (absent → null); `ScanSummary.fromJson({...scanJson(), 'project_id': 'p1', 'project_name': 'flask-vibe'})` reads both.

- [ ] **Step 2: Stubs, RED commit, CI loop** — stubs return `ScanState.running`, `''`, `null`, empty tiles. Commit `test(frontend): DF-03 status vocabulary tests (RED)`. Expected: Test FAIL in `status_test.dart`, `status_widgets_test.dart`, the appended model/format tests; existing tests still pass.

- [ ] **Step 3: Implement** per Interfaces (the issues label lists non-zero severities in `kSeverityOrder`, lower-case, joined with `, `; footer parts sorted by count desc, then code order; `n == 1 ? 'check' : 'checks'`).

- [ ] **Step 4: GREEN commit, CI loop** — commit `feat(frontend): DF-03 one status vocabulary with coverage reason copy`. Expected: GREEN (every `frontend` step success).

### Task DF-04: App shell — sidebar with lockup, four destinations and project shortcuts; bottom bar below 800 px

**Files:**
- Modify: `frontend/lib/features/shell/app_shell.dart` (rewrite), `frontend/lib/core/responsive.dart` (`kRailMinWidth = 800`, `useNavigationRail` ⇒ `width >= 800`), `frontend/lib/core/models.dart` (`Project`), `frontend/lib/core/api_client.dart` (`projects()`), `frontend/lib/core/providers.dart` (`projectsProvider`), `frontend/lib/core/status.dart` (`projectStateOf`), `frontend/test/support/fakes.dart` (`fakeProject`, `projectJson`)
- Test: `frontend/test/features/app_shell_test.dart` (rewrite), `frontend/test/core/api_client_test.dart`, `frontend/test/core/models_test.dart` (append); `frontend/test/app_test.dart` (replace `find.byType(NavigationRail)` with `find.byKey(const Key('shell-rail'))` and override `projectsProvider` with `[]` in its `app()` harness)

**Interfaces:**
- Consumes: `SonarMark`, `VsText`, `VsColors`, `StatusTile`, `GlassLevel`/`appearanceProvider` (glass wiring itself is DF-12), existing `goBackOr`/`AppBackButton` (unchanged, reused by every page).
- Produces:
  - `@immutable class Project { id, name, createdAt (DateTime?), scanCount (int), latestScanId (String?), latestStatus (String?), latestGrade (String?), grades (List<String?>, last ≤ 8 kept), firstGrade (String?), lastScannedAt (DateTime?), openCount (int); factory Project.fromJson(Map<String, Object?>); String get title => escapeControlChars(name); }` — JSON keys exactly `id, name, created_at, scan_count, latest_scan_id, latest_status, latest_grade, grades, first_grade, last_scanned_at, open_count`.
  - `Future<List<Project>> ApiClient.projects()` → `GET /api/projects`, reads `items`.
  - `final projectsProvider = FutureProvider.autoDispose<List<Project>>` (server order = `last_scanned_at` desc).
  - `ScanState? projectStateOf(Project p)` — null when `latestStatus == null`; queued/running → running; failed → failed; cancelled → cancelled; done: `latestGrade == null` → nothingScanned, `openCount > 0` → issues, else clean (the same open-vs-handled rule as `scanStateOf`, cross-plan ruling).
  - `const List<ShellDestination> kShellDestinations` = Dashboard `/` · New scan `/scan/new` · Projects `/projects` · Settings `/settings` (icons `dashboard_outlined/dashboard`, `add_circle_outline/add_circle`, `folder_outlined/folder`, `settings_outlined/settings`); `int shellIndexFor(String location)` (`/scan/new` → 1, `/projects…` → 2, `/settings` → 3, else 0); `const int kMaxProjectShortcuts = 5`.
  - `AppShell` (same constructor): width ≥ 800 → `Row(VsSidebar 232 px, VerticalDivider(width: 1), Expanded(MaxWidthBox(1400, child)))`, sidebar `Key('shell-rail')`: lockup (`Semantics(button: true, label: 'VibeScan home')`, `SonarMark(size: 28)` + "VibeScan" `VsText.heading`, tap → `context.go('/')`), four 44 px destination rows (selected row: `tint` 12 % wash + `tintText` label, `Semantics(selected: true)`), a divider, group label `PROJECTS` (`VsText.groupLabel`), then ≤ 5 shortcut rows (`StatusTile(state: projectStateOf(p) ?? ScanState.cancelled, grade: p.latestGrade, size: 20)` + `p.title`, one line, ellipsis; tap → `context.go('/projects/${p.id}')`). Shortcut section hidden while loading, on error and when the list is empty. Below 800 → Material `NavigationBar(key: Key('shell-bar'))` with the four destinations, no shortcuts.

- [ ] **Step 1: Write the failing tests**

`test/features/app_shell_test.dart` (routes: `stubRoute` for `/`, `/scan/new`, `/projects`, `/projects/:id` (label `PROJECT <id>`), `/settings`, all inside a `ShellRoute(builder: (c, s, child) => AppShell(location: s.uri.path, child: child))`):

```dart
List<Project> projects(int n) => [for (var i = 1; i <= n; i++) fakeProject(id: 'p$i', name: i == 2 ? 'evil\u202Ename' : 'proj $i')];

testWidgets('sidebar navigates to all four destinations', (tester) async {
  final r = await pumpRouted(tester, initial: '/', routes: shell, overrides: [projectsProvider.overrideWith((ref) async => projects(1))]);
  expect(find.byKey(const Key('shell-rail')), findsOneWidget);
  for (final (label, path) in [('Projects', '/projects'), ('Settings', '/settings'), ('New scan', '/scan/new'), ('Dashboard', '/')]) {
    await tester.tap(find.descendant(of: find.byKey(const Key('shell-rail')), matching: find.text(label)));
    await tester.pump(const Duration(milliseconds: 300));
    expect(locationOf(r), path);
  }
});

for (final (width, rail) in [(799.0, false), (800.0, true), (801.0, true)]) {
  testWidgets('at $width px the ${rail ? 'sidebar' : 'bottom bar'} is used', (tester) async {
    final r = await pumpRouted(tester, initial: '/settings', routes: shell, width: width,
        overrides: [projectsProvider.overrideWith((ref) async => projects(3))]);
    expect(find.byKey(const Key('shell-rail')), rail ? findsOneWidget : findsNothing);
    expect(find.byKey(const Key('shell-bar')), rail ? findsNothing : findsOneWidget);
    expect(find.text('proj 1'), rail ? findsOneWidget : findsNothing); // shortcuts only in the sidebar
    if (!rail) {
      await tester.tap(find.descendant(of: find.byKey(const Key('shell-bar')), matching: find.text('Projects')));
      await tester.pump(const Duration(milliseconds: 300));
      expect(locationOf(r), '/projects');
    }
  });
}

testWidgets('the logo lockup always goes home', (tester) async {
  final r = await pumpRouted(tester, initial: '/projects/p9', routes: shell, overrides: [projectsProvider.overrideWith((ref) async => [])]);
  await tester.tap(find.bySemanticsLabel('VibeScan home'));
  await tester.pump(const Duration(milliseconds: 300));
  expect(locationOf(r), '/');
});

testWidgets('at most five project shortcuts, escaped, each opens its project', (tester) async {
  final r = await pumpRouted(tester, initial: '/', routes: shell, overrides: [projectsProvider.overrideWith((ref) async => projects(7))]);
  expect(find.text('PROJECTS'), findsOneWidget);
  for (final n in ['proj 1', 'evil\\u202Ename', 'proj 3', 'proj 4', 'proj 5']) {
    expect(find.text(n), findsOneWidget);
  }
  expect(find.text('proj 6'), findsNothing);
  await tester.tap(find.text('proj 3'));
  await tester.pump(const Duration(milliseconds: 300));
  expect(locationOf(r), '/projects/p3');
  expect(find.text('PROJECT p3'), findsOneWidget);
});

testWidgets('projects endpoint failing hides the shortcuts quietly', (tester) async {
  await pumpRouted(tester, initial: '/', routes: shell,
      overrides: [projectsProvider.overrideWith((ref) async => throw const ApiException(404, 'http_404', 'nope', ''))]);
  expect(find.text('PROJECTS'), findsNothing);
  expect(find.text('Settings'), findsOneWidget);
  expect(find.textContaining('nope'), findsNothing);
});

testWidgets('sidebar targets are ≥ 44 px and labelled', (tester) async {
  await pumpRouted(tester, initial: '/', routes: shell, overrides: [projectsProvider.overrideWith((ref) async => projects(3))]);
  await expectLater(tester, meetsGuideline(iOSTapTargetGuideline));
  await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
});

test('shellIndexFor', () {
  expect(kShellDestinations.map((d) => d.path), ['/', '/scan/new', '/projects', '/settings']);
  expect([for (final l in ['/', '/scan/new', '/projects', '/projects/p1', '/settings', '/scans/a/findings', '/patterns/x']) shellIndexFor(l)],
      [0, 1, 2, 2, 3, 0, 0]);
});

test('projectStateOf', () {
  expect(projectStateOf(fakeProject(latestStatus: null)), isNull);
  expect(projectStateOf(fakeProject(latestStatus: 'done', latestGrade: null)), ScanState.nothingScanned);
  expect(projectStateOf(fakeProject(latestStatus: 'done', latestGrade: 'C', openCount: 2)), ScanState.issues);
  expect(projectStateOf(fakeProject(latestStatus: 'done', latestGrade: 'A', openCount: 0)), ScanState.clean);
  expect(projectStateOf(fakeProject(latestStatus: 'done', latestGrade: 'C', openCount: 0)), ScanState.clean); // all handled: same rule as scanStateOf
  expect(projectStateOf(fakeProject(latestStatus: 'running')), ScanState.running);
});
```

`api_client_test.dart`: `projects()` sends `GET http://127.0.0.1:8000/api/projects` with `X-VibeScan: 1` and parses `{'items': [projectJson(grades: [null, 'D', 'B'])]}` → `grades == [null, 'D', 'B']`, `lastScannedAt` UTC. `models_test.dart`: `Project.fromJson` with 10 grades keeps the last 8; missing fields default (`scanCount 0`, `grades []`).

`fakes.dart`: `Project fakeProject({String id = 'p1', String name = 'flask-vibe', String? latestStatus = 'done', String? latestGrade = 'B', List<String?> grades = const ['D', 'C', 'B'], String? firstGrade = 'D', int openCount = 3, int scanCount = 3})` and `Map<String, Object?> projectJson({String id = 'p1', String name = 'flask-vibe', List<String?> grades = const ['D', 'C', 'B']})`.

- [ ] **Step 2: Stubs, RED commit, CI loop** — `kRailMinWidth` stays 801, shortcuts not rendered, `projects()` throws. Commit `test(frontend): DF-04 shell, breakpoint and shortcuts tests (RED)`. Expected: Test FAIL in `app_shell_test.dart` (800 px case, destinations, lockup, shortcuts) and the new client/model tests.

- [ ] **Step 3: Implement** per Interfaces. Existing pages keep working; the `/projects` routes are added to `app.dart` in DF-09 (until then the real app shows NotFoundPage for them).

- [ ] **Step 4: GREEN commit, CI loop** — commit `feat(frontend): DF-04 sidebar with Sonar lockup, Projects and shortcuts`. Expected: GREEN (every `frontend` step success).

### Task DF-05a: Results data — plain titles, rule families, remediation split, segments and counts

(DF-05 is split: this task is pure data and providers; DF-05b is the page. `families.dart` moves here from DF-08 because the results row and Home both use it.)

**Files:**
- Create: `frontend/lib/core/titles.dart`, `frontend/lib/core/families.dart`, `frontend/lib/core/remediation.dart`, `frontend/lib/features/results/segments.dart`
- Modify: `frontend/lib/core/models.dart` (`Finding.statusChangedAt`, `Finding.resolvedAt` from `status_changed_at`/`resolved_at`), `frontend/lib/features/findings/finding_detail_page.dart` (import `safeExternalUri` from `remediation.dart` instead of defining it), `frontend/test/support/fakes.dart` (`fakeFinding({…, String ruleId = 'B608'})`)
- Test: `frontend/test/core/titles_test.dart`, `frontend/test/core/families_test.dart`, `frontend/test/core/remediation_test.dart`, `frontend/test/features/results/segments_test.dart`

**Interfaces:**
- Consumes: `Finding`, `FindingsFilters`, `findingsProvider`, `apiClientProvider`, `ApiClient.findings(...)` (comma-separated `severity`/`status` strings pass through unchanged; `Uri` encodes `,` as `%2C`, which the backend decodes).
- Produces:
  - `const Map<String, String> kPlainTitles` and `String plainTitle(Finding f)` → `kPlainTitles[f.ruleId] ?? escapeControlChars(f.title)`. Table (plan-chosen copy, exact): B101 "Security check done with assert", B102 "Code run with exec()", B103 "File permissions set too wide", B104 "Server listens on every network address", B105 "Password written in the code", B106 "Password passed as a fixed argument", B107 "Password used as a default value", B108 "Temporary file in a shared, guessable place", B110 "Error silently ignored", B112 "Error silently skipped in a loop", B113 "Web request without a timeout", B201 "Flask debug mode left on", B202 "Archive unpacked without checking paths", B301 "Loading pickle data (can run code)", B302 "Loading marshal data (can run code)", B303 "Weak hash (MD5 or SHA-1)", B304 "Weak cipher", B305 "Weak cipher mode", B307 "Code run with eval()", B310 "URL opened without checking its scheme", B311 "Guessable random numbers", B312 "Unencrypted Telnet connection", B313–B320 (each) "XML parsed unsafely", B321 "Unencrypted FTP connection", B323 "Certificate checks turned off", B324 "Weak hash (MD5 or SHA-1)", B401 "Telnet module imported", B402 "FTP module imported", B403 "Pickle module imported", B405–B411 (each) "Unsafe XML library imported", B501 "Web request with certificate checks off", B502 "Old, broken SSL/TLS version", B503 "Old SSL/TLS versions allowed", B504 "SSL/TLS without a version", B505 "Encryption key too short", B506 "YAML loaded unsafely (can run code)", B507 "SSH host key not checked", B601 "Shell command through Paramiko", B602 "Shell command run with shell=True", B603 "Program started — check where its input comes from", B604 "Function called with shell=True", B605 "Shell command started from a string", B606 "Program started without a shell", B607 "Program started by a partial path", B608 "Database query built from text (SQL injection)", B609 "Wildcard in a shell command", B610 "Raw SQL in Django extra()", B611 "Raw SQL in Django RawSQL", B701 "Jinja2 templates without auto-escaping", B702 "Mako templates without escaping", B703 "HTML marked safe in Django", B704 "HTML marked safe with markupsafe".
  - `@immutable class RuleFamily { const RuleFamily(this.id, this.title); final String id; final String title; }`; `const Map<String, String> kRuleFamilyOf` (rule id → family id) and `const Map<String, RuleFamily> kRuleFamilies`; `RuleFamily? familyFor(String ruleId)`. Families (id, title, rule ids — exact): `sql_injection` "SQL built from strings" B608 B610 B611 · `shell_injection` "Shell commands built from input" B601 B602 B603 B604 B605 B606 B607 B609 · `code_eval` "Running code from strings" B102 B307 · `unsafe_deserialization` "Loading untrusted data formats" B301 B302 B403 B506 · `xml_parsing` "Unsafe XML parsing" B313–B320 B405–B411 · `archive_extraction` "Unpacking archives without checks" B202 · `unescaped_html` "HTML output without escaping" B701 B702 B703 B704 · `weak_random` "Guessable random values" B311 · `missing_timeout` "Network calls without a timeout" B113 · `debug_mode` "Debug mode left on" B201 · `open_binding` "Listening on every network interface" B104 · `temp_files` "Predictable temporary files" B108 · `hardcoded_secrets` "Passwords and keys in code" B105 B106 B107 · `tls_verification` "Turned-off certificate checks" B323 B501 B502 B503 B504 B507 · `plaintext_protocols` "Unencrypted protocols" B312 B321 B401 B402 · `url_schemes` "Opening URLs without checking the scheme" B310 · `weak_crypto` "Weak hashing or encryption" B303 B304 B305 B324 B505 · `assert_checks` "Security checks done with assert" B101 · `swallowed_errors` "Errors silently ignored" B110 B112 · `file_permissions` "Files open to everyone" B103.
  - `@immutable class RemediationParts { const RemediationParts({required this.why, required this.fix, this.link}); final String why; final String fix; final Uri? link; }`; `RemediationParts splitRemediation(String text)` — CRLF → LF, trim; if the last non-empty line matches `^See:\s*(\S+)\s*$` it is removed and `link = safeExternalUri(captured)`; the rest splits at the first `\n\s*\n`: `why` = first paragraph with internal newlines collapsed to single spaces, escaped; `fix` = remainder trimmed, escaped with `keepWhitespace: true`. `Uri? safeExternalUri(String? href)` moved here unchanged (http/https only).
  - `enum ResultsSegment { all, fixSoon, worthALook, done }`; `String segmentLabel(ResultsSegment s)` → `All` / `Fix soon` / `Worth a look` / `Done`; constants `kFixSoonSeverities = 'critical,high,medium'`, `kWorthALookSeverities = 'low,info'`, `kOpenStatuses = 'open,confirmed'`, `kDoneStatuses = 'fixed,false_positive,accepted_risk,dismissed'`; `bool isDoneStatus(String status)`; `FindingsFilters filtersFor(ResultsSegment s, {String q = '', String category = '', int offset = 0})` (limit 50, sort `severity`; all → no severity/status; fixSoon → fix-soon severities + open statuses; worthALook → low/info + open; done → done statuses).
  - `@immutable class SegmentCounts { const SegmentCounts({required this.all, required this.fixSoon, required this.worthALook, required this.done}); int of(ResultsSegment s); }`; `final segmentCountsProvider = FutureProvider.autoDispose.family<SegmentCounts, String>` — reads `scanProvider(scanId).future`; `fixSoon`/`worthALook` = `total` of two `findings(scanId, limit: 1, …)` calls (`Future.wait`); `done` = sum of `summary.byStatus` for the done statuses, or a third `limit=1` query when `byStatus` is empty (legacy); `all` = `summary.total` (decision 3).
  - `@immutable class FindingGroup { const FindingGroup(this.title, this.items); final String title; final List<Finding> items; }`; `List<FindingGroup> groupsFor(ResultsSegment s, List<Finding> items)` — all (cross-plan ruling: severity AND status) → `Fix soon` (open/confirmed, critical/high/medium), `Worth a look` (open/confirmed, low/info/unknown severity), `Done` (every other status), in that order, empty groups dropped; fixSoon → one `Fix soon`; worthALook → one `Worth a look`; done → one `Done`.

- [ ] **Step 1: Write the failing tests**

```dart
// titles_test.dart
test('plain titles by rule id, unknown titles pass through escaped', () {
  expect(plainTitle(fakeFinding(title: 'hardcoded_sql_expressions')), 'Database query built from text (SQL injection)');
  expect(plainTitle(fakeFinding(title: 'x', ruleId: 'B113')), 'Web request without a timeout');
  expect(plainTitle(fakeFinding(title: 'Odd\u202Etitle', ruleId: 'Z999')), 'Odd\\u202Etitle');
  for (final id in ['B313', 'B320']) expect(kPlainTitles[id], 'XML parsed unsafely');
  for (final id in ['B405', 'B411']) expect(kPlainTitles[id], 'Unsafe XML library imported');
});

// families_test.dart
test('every mapped rule points at a defined family', () {
  for (final e in kRuleFamilyOf.entries) expect(kRuleFamilies.containsKey(e.value), isTrue, reason: e.key);
  expect(familyFor('B608')!.title, 'SQL built from strings');
  expect(familyFor('B602')!.id, 'shell_injection');
  expect(familyFor('B105')!.id, 'hardcoded_secrets');
  expect(familyFor('B999'), isNull);
  // every Bandit id the backend maps to a category has a family (backend/app/findings/categories.py)
  for (final id in ['B608','B602','B603','B604','B605','B606','B607','B307','B102','B609','B610','B611','B301','B302',
      'B403','B506','B202','B313','B320','B405','B411','B701','B704','B311','B113','B201','B104','B108','B105','B106',
      'B107','B501','B502','B503','B504','B505','B507','B323','B310','B312','B321','B401','B402','B303','B324','B304','B305']) {
    expect(familyFor(id), isNotNull, reason: id);
  }
});

// remediation_test.dart
test('Bandit remediation: why + link, empty fix (decision 4)', () {
  final p = splitRemediation('Possible SQL injection vector through string-based query construction.\n\n'
      'See: https://bandit.readthedocs.io/en/1.9.4/plugins/b608_hardcoded_sql_expressions.html');
  expect(p.why, 'Possible SQL injection vector through string-based query construction.');
  expect(p.fix, '');
  expect(p.link.toString(), 'https://bandit.readthedocs.io/en/1.9.4/plugins/b608_hardcoded_sql_expressions.html');
});
test('first paragraph is why, the rest is fix', () {
  final p = splitRemediation('Line one\r\nline two.\r\n\r\nUse parameters.\n\nAlso validate.\n\nSee: https://x.test/a');
  expect(p.why, 'Line one line two.');
  expect(p.fix, 'Use parameters.\n\nAlso validate.');
  expect(p.link, Uri.parse('https://x.test/a'));
});
test('unsafe See: links are dropped, text is escaped', () {
  final p = splitRemediation('Bad\u202E thing.\n\nSee: javascript:alert(1)');
  expect(p.why, 'Bad\\u202E thing.');
  expect(p.link, isNull);
  expect(p.fix, '');
  expect(splitRemediation('').why, '');
  expect(splitRemediation('Only why.').link, isNull);
});

// segments_test.dart
test('segment filters', () {
  expect(filtersFor(ResultsSegment.fixSoon).severity, 'critical,high,medium');
  expect(filtersFor(ResultsSegment.fixSoon).status, 'open,confirmed');
  expect(filtersFor(ResultsSegment.worthALook).severity, 'low,info');
  expect(filtersFor(ResultsSegment.done).status, 'fixed,false_positive,accepted_risk,dismissed');
  expect(filtersFor(ResultsSegment.done).severity, '');
  expect(filtersFor(ResultsSegment.all, q: 'sql', offset: 100), const FindingsFilters(q: 'sql', offset: 100));
});
test('segmentCountsProvider: two limit-1 queries, Done and All from the summary', () async {
  final log = <http.Request>[];
  final totals = {'critical,high,medium|open,confirmed': 3, 'low,info|open,confirmed': 7, '|fixed,false_positive,accepted_risk,dismissed': 9};
  ProviderContainer containerFor(RiskSummary summary) => ProviderContainer(overrides: [
    scanProvider.overrideWith((ref, id) => Stream.value(fakeScan(id: id, status: 'done', summary: summary))),
    apiClientProvider.overrideWithValue(apiWith(recordingClient(log, (r) {
      final q = r.url.queryParameters;
      return {'total': totals['${q['severity'] ?? ''}|${q['status'] ?? ''}'], 'items': []};
    })))]);
  final c = containerFor(fakeSummary(total: 12, byStatus: const {'open': 9, 'confirmed': 1, 'fixed': 1, 'false_positive': 1}));
  addTearDown(c.dispose);
  final counts = await c.read(segmentCountsProvider('abc').future);
  expect([counts.all, counts.fixSoon, counts.worthALook, counts.done], [12, 3, 7, 2]); // done from by_status
  expect(log, hasLength(2));
  expect(log.every((r) => r.url.queryParameters['limit'] == '1' && r.url.path == '/api/scans/abc/findings'), isTrue);
  log.clear();
  final legacy = containerFor(fakeSummary(total: 12)); // no by_status → Done needs its own query
  addTearDown(legacy.dispose);
  expect((await legacy.read(segmentCountsProvider('abc').future)).done, 9);
  expect(log, hasLength(3));
});
test('groupsFor: All groups by severity AND status', () {
  final items = [fakeFinding(id: 1, severity: 'high'), fakeFinding(id: 2, severity: 'low'), fakeFinding(id: 3, severity: 'medium', status: 'fixed'),
    fakeFinding(id: 4, severity: 'critical', status: 'confirmed'), fakeFinding(id: 5, severity: 'info', status: 'dismissed')];
  expect(groupsFor(ResultsSegment.all, items).map((g) => (g.title, g.items.map((f) => f.id).toList())).toList(),
      [('Fix soon', [1, 4]), ('Worth a look', [2]), ('Done', [3, 5])]);
  expect(groupsFor(ResultsSegment.done, [items[2]]).single.title, 'Done');
  expect(groupsFor(ResultsSegment.all, const []), isEmpty);
});
```

(`fakeFinding` in `test/support/fakes.dart` gains a `String ruleId = 'B608'` parameter.)

- [ ] **Step 2: Stubs, RED commit, CI loop** — empty tables, functions returning `''`/defaults. Commit `test(frontend): DF-05a titles, families, remediation and segment tests (RED)`. Expected: Test FAIL in the four new files.

- [ ] **Step 3: Implement** per Interfaces.

- [ ] **Step 4: GREEN commit, CI loop** — commit `feat(frontend): DF-05a plain titles, rule families, remediation split, segment counts`. Expected: GREEN (every `frontend` step success).

### Task DF-05b: Results page rewrite (verdict, tiles, segments, grouped rows that expand in place, footer, deep link)

**Files:**
- Create: `frontend/lib/features/results/{results_page,verdict_row,count_tiles,finding_row,code_view,linked_finding}.dart`
- Modify: `frontend/lib/core/api_client.dart` (`Future<Finding> updateFinding(int id, {required String status})` sends only `{"status": status}`; the `note` parameter is removed — no UI edits notes any more, and the contract says `note` is sent only when the note itself is edited), `frontend/test/core/api_client_test.dart` (the PATCH body test expects `{'status': 'fixed'}` exactly), `frontend/lib/app.dart` (`/scans/:id/findings` → `ResultsPage`; add `/scans/:id/findings/:fid` → `ResultsPage(linkedFindingId:)`, non-integer fid → `NotFoundPage`; **remove** `/findings/:fid`), `frontend/test/app_test.dart` (`/findings/7` now shows `NotFoundPage`)
- Modify (tests): `frontend/test/support/fakes.dart` (`Map<String, Object?> findingJson({int id = 7, String status = 'open'})` — the full `FindingOut` shape of `fakeFinding`)
- Delete: `frontend/lib/features/findings/finding_detail_page.dart`, `frontend/test/features/finding_detail_page_test.dart` (its `CodeView`, `highlightLine`, `highlightLanguageFor`, `contextFirstLine`, `EvidenceTable` and link-confirm dialog move to `results/code_view.dart`; their tests move to `test/features/results/code_view_test.dart` unchanged apart from imports)
- Test: `frontend/test/features/results/results_page_test.dart`, `frontend/test/features/results/finding_row_test.dart`, `frontend/test/features/results/verdict_test.dart`, `frontend/test/features/results/code_view_test.dart`

**Interfaces:**
- Consumes: DF-03 `scanStateOf`, `scanStateReason`, `failureHint`, `coverageFooter`, `checksRanText`, `gradeColor`, `gradeTextColor`; DF-05a `plainTitle`, `splitRemediation`, `ResultsSegment`, `filtersFor`, `segmentLabel`, `segmentCountsProvider`, `groupsFor`, `isDoneStatus`; `scanProvider`, `findingsProvider`, `findingProvider`, `ApiClient.updateFinding(id, status:)` (changed here), `VsPanel`, `AppBackButton`.
- Produces:
  - `class ResultsPage extends ConsumerStatefulWidget { const ResultsPage({super.key, required this.scanId, this.linkedFindingId}); final String scanId; final int? linkedFindingId; }`
  - `String verdictText(ScanSummary scan, SegmentCounts? counts)` — issues: `fix = counts?.fixSoon ?? (critical + high + medium from bySeverity)`; `fix > 0` → `'$fix thing(s) to fix before you share this'` (`thing` when 1); else `worth = counts?.worthALook ?? (low + info)`, `worth > 0` → `'$worth thing(s) worth a look — nothing urgent'`, else `'Everything here has been handled'`; clean with `total == 0` → `'Nothing to fix — this scan came back clean'`; clean with `total > 0` (all handled) → `'Everything here has been handled'`; nothingScanned → `'Nothing was scanned: ${scanStateReason(scan)}'`; failed → `'Scan failed: ${escaped error ?? 'unknown error'}'`; cancelled → `'This scan was cancelled'`; running → `'Still scanning…'`.
  - `class GradeRing extends StatelessWidget { const GradeRing({super.key, required this.scan, this.size = 88}); }` — issues/clean: grade letter in `gradeTextColor`, arc = `risk / 100` in `gradeColor`; nothingScanned `!` (`amberText`), failed `Icons.close_rounded` (`critical`), cancelled `Icons.stop_rounded` (`secondaryLabel`), no arc; track `separator`; scale-in 250 ms unless reduce motion. `Semantics(label: 'Grade B, risk 12')` / the state label.
  - `class VerdictRow` (ring, `verdictText` in `VsText.title`, meta line `[scan.title, filesScannedText(summary), checksRanText(scan), relativeTime(finishedAt ?? createdAt)]` non-null joined ` · `, where `String? filesScannedText(RiskSummary? s)` → `'1 file scanned'` / `'<n> files scanned'` from `filesScanned`, null when absent (decision 5); actions **Rescan** `Key('results-rescan')` → `context.push(projectId == null ? '/scan/new' : '/scan/new?project=<encoded id>')` and **Export** disabled inside `Tooltip(message: 'Exports arrive in a later update')`); failed adds `failureHint(scan)` below.
  - `class CountTiles extends StatelessWidget { const CountTiles({super.key, required this.bySeverity}); }` — Critical/High/Medium/Low; 3 px top edge `severity(s)`, value `VsText.title` in `label`; zero → value in `tertiaryText`, edge `separator`; each tile `Semantics(label: '<n> <severity>')`.
  - `class FindingRow extends StatelessWidget { const FindingRow({super.key, required this.finding, required this.expanded, required this.onToggle, required this.onTriage, this.busy = false}); final Future<void> Function(String status) onTriage; }` — collapsed: 32 px icon tile (`categoryIcon`, `severityText` on `pillBackground`), title `plainTitle` (`maxLines: expanded ? null : 2`, ellipsis), meta `'<escaped file or "no file"> · line <n> · <categoryLabel>'` (line part omitted when null; 1 line, ellipsis), severity pill (`severityLabel` in `severityText` on `pillBackground`, radius 999), for done statuses a `statusLabel` word, chevron rotating 90° (250 ms, none under reduce motion); whole row is one ≥ 44 px `InkWell` with `Semantics(button: true, expanded:)`. Expanded: `why` (if non-empty), `CodeView` (context lines with lines `lineStart..lineEnd` marked: 3 px left border `tint` + `alphaBlend(tint @ 0.12, codeBackground)` wash, text `codeText` on `codeBackground`), **Fix** box (if `fix` non-empty; `fixBackground`, label `FIX` `VsText.groupLabel` + text in `fixText`), actions (`open|confirmed`: `Mark as fixed` `Key('triage-fixed')` → `'fixed'`, `Not an issue` `Key('triage-false-positive')` → `'false_positive'`; done statuses: `Reopen` `Key('triage-reopen')` → `'open'`), and a collapsed **Scanner details** toggle (`Icons.chevron_right`) revealing rule id, scanner (`sourceTool`), confidence, the raw title + remediation (escaped, `keepWhitespace`), `EvidenceTable`, and "Open scanner documentation" for `link` (existing confirm dialog, `safeExternalUri` only).
  - `class LinkedFindingPanel extends ConsumerWidget { const LinkedFindingPanel({super.key, required this.scanId, required this.findingId, required this.onTriage}); }` — `VsPanel` with group label `LINKED FINDING` and an expanded `FindingRow` from `findingProvider(findingId)`; error → "That finding could not be loaded."; other scan → "That finding belongs to another scan." + button "Open its results" (`context.go('/scans/<its scan>/findings/<id>')`).
  - Page behaviour: header = `AppBackButton(fallback: '/')`, title `scan.title`, search `TextField(key: Key('results-search'), hintText 'Search findings')` debounced by `const Duration kResultsSearchDebounce = Duration(milliseconds: 300)` (defined in `results_page.dart`), category `PopupMenuButton(key: Key('results-category'), tooltip: 'Category')` listing "All categories" + `summary.byCategory` keys in `kCategoryIds` order (`categoryLabel`), step-log `IconButton(Icons.timeline, tooltip: 'Step log')` → `context.push('/scans/<id>')`. Body: `VerdictRow`; for issues/clean `CountTiles`, the segmented switcher (`SegmentedButton<ResultsSegment>`, labels `'<label> · <count>'`, plain `<label>` while counts load), the linked panel, one `VsPanel` per `FindingGroup` (group label uppercase, one expanded row per group), `Load more` `Key('results-load-more')` while loaded < page total (pages of 50 via `filtersFor(seg, q:, category:, offset: i * 50)`), then the footer `Key('results-footer')` = `coverageFooter(scan)`. nothingScanned shows the footer and "Nothing was checked, so there is nothing to list."; clean shows "No findings."; failed/cancelled show only the verdict row (+ hint). Triage: `updateFinding(f.id, status: s)` (body `{"status": s}` only — cross-plan ruling), then `ref.invalidate(findingsProvider)`, `ref.invalidate(scanProvider(scanId))` (the backend overlays `by_status` live), `ref.invalidate(segmentCountsProvider(scanId))`, `ref.invalidate(findingProvider(f.id))`; an `ApiException` shows a SnackBar with the escaped `display`. Deep link: if `linkedFindingId` is in the first loaded page, that row starts expanded and `Scrollable.ensureVisible` runs after the first frame; otherwise `LinkedFindingPanel` is shown and the lists skip that id (shown iff not in the first page — deterministic, no duplicates).

- [ ] **Step 1: Write the failing tests**

Harness (`results_page_test.dart`): `Future<GoRouter> pumpResults(WidgetTester t, {ScanSummary? scan, String initial = '/scans/abc/findings', FindingsPage Function(FindingsKey key)? page, Map<int, Finding> byId = const {}, double width = 1200})`; `keys` (recorded `FindingsKey`s), `log` (recorded requests) and `countsCalls` (number of `segmentCountsProvider` builds) are test-file globals reset in `setUp`. Routes `stubRoute('/', 'HOME')`, `GoRoute('/scans/:id/findings', → ResultsPage)`, `GoRoute('/scans/:id/findings/:fid', → ResultsPage(linkedFindingId: int.parse(fid)))`, `stubRoute('/scans/:id', 'LOG')`, `GoRoute('/scan/new', builder: (_, s) => Text('NEW ${s.uri.queryParameters['project'] ?? '-'}'))`. Overrides: `scanProvider` → `Stream.value(scan)`, `segmentCountsProvider` → counter + `SegmentCounts(all: 3, fixSoon: 2, worthALook: 1, done: 0)`, `findingsProvider` → records keys in `keys` and returns `page(key)`, `findingProvider`, `apiClientProvider` → `apiWith(recordingClient(log, (r) => findingJson(status: jsonDecode(r.body)['status'])))`. Default `scan` = done, `fakeSummary(total: 3, filesScanned: 23, byStatus: {'open': 3}, bySeverity: {'high': 2, 'low': 1}, coverageReasons: {'rate_limit': 'no_detector', 'mfa': 'no_detector', 'api_auth': 'no_detector', 'email_auth': 'not_applicable'})`, 12-category coverage with 8 ran; default page = ids 7 (high, B608), 8 (high, B113), 9 (low, B311).

```dart
testWidgets('verdict, meta, tiles and footer read at a glance', (tester) async {
  await pumpResults(tester);
  expect(find.text('2 things to fix before you share this'), findsOneWidget);
  expect(find.textContaining('23 files scanned · 8 of 12 checks ran'), findsOneWidget); // default summary has filesScanned: 23
  expect(find.bySemanticsLabel('0 critical'), findsOneWidget);
  expect(find.bySemanticsLabel('2 high'), findsOneWidget);
  final zero = tester.widget<Text>(find.descendant(of: find.bySemanticsLabel('0 critical'), matching: find.text('0')));
  expect(zero.style!.color, VsColors.light.tertiaryText);
  expect(find.text('3 checks skipped (no detector yet) · 1 check skipped (not applicable to uploads)'), findsOneWidget);
  expect(find.text('Fix soon · 2'), findsOneWidget);
  expect(find.text('Worth a look · 1'), findsOneWidget);
  expect(find.text('Done · 0'), findsOneWidget);
});

testWidgets('segments query multi-value filters', (tester) async {
  await pumpResults(tester);
  await tester.tap(find.text('Fix soon · 2'));
  await tester.pump();
  expect(keys.last.filters.severity, 'critical,high,medium');
  expect(keys.last.filters.status, 'open,confirmed');
  await tester.tap(find.text('Done · 0'));
  await tester.pump();
  expect(keys.last.filters.status, 'fixed,false_positive,accepted_risk,dismissed');
});

testWidgets('one expanded row per group; scanner details folded', (tester) async {
  await pumpResults(tester);
  await tester.tap(find.text('Database query built from text (SQL injection)'));
  await tester.pump(const Duration(milliseconds: 300));
  expect(find.text('Use query parameters instead of f-strings.'), findsOneWidget); // fakeFinding why
  expect(find.text('B608'), findsNothing);
  await tester.tap(find.text('Scanner details'));
  await tester.pump(const Duration(milliseconds: 300));
  expect(find.textContaining('B608'), findsWidgets);
  await tester.tap(find.text('Web request without a timeout'));
  await tester.pump(const Duration(milliseconds: 300));
  expect(find.text('Use query parameters instead of f-strings.'), findsOneWidget); // only row 8's copy now
  expect(find.byKey(const Key('triage-fixed')), findsOneWidget);
});

testWidgets('triage buttons PATCH fixed / false_positive / open and refresh counts', (tester) async {
  await pumpResults(tester);
  await tester.tap(find.text('Database query built from text (SQL injection)'));
  await tester.pump(const Duration(milliseconds: 300));
  final before = countsCalls;
  await tester.tap(find.byKey(const Key('triage-fixed')));
  await tester.pump();
  expect(log.single.method, 'PATCH');
  expect(log.single.url.path, '/api/findings/7');
  expect(jsonDecode(log.single.body), {'status': 'fixed'}); // never a note key
  expect(log.single.headers['X-VibeScan'], '1');
  await tester.pump();
  expect(countsCalls, greaterThan(before));
});
```

Further tests in the same file (same harness; assertions exact):
- "Not an issue sends false_positive; a fixed row offers Reopen → open" — row with `status: 'fixed'` shows `Reopen` and the word `Fixed`; tapping sends exactly `{'status': 'open'}`.
- "Back returns to where the user came from" — start `/`, `router.push('/scans/abc/findings')`, tap `Key('app-back')` → `locationOf(r) == '/'`; start directly at `/scans/abc/findings` → Back → `'/'`.
- "Rescan opens New scan with the project; Export is disabled with a tooltip" — tap `results-rescan` → text `NEW p1`; `find.byTooltip('Exports arrive in a later update')` findsOneWidget; tapping Export records no request and the location is unchanged.
- "step log icon pushes the log and Back comes back" — tap tooltip `Step log` → `LOG`; `router.pop()` → results visible again, `canPop()` false.
- "deep link to a loaded finding expands and reveals it" — initial `/scans/abc/findings/9` → row 9's why text visible, `tester.getRect(find.text('Guessable random numbers')).top` within the 900 px viewport.
- **Review Focus 2** "deep link to an unloaded finding pins it and is not duplicated" — page 1 (offset 0) = 50 findings ids 1–50, total 60, page 2 (offset 50) contains id 51…60 incl. 55 titled `'Unique 55'` (rule `Z1`); initial `/scans/abc/findings/55` → `LINKED FINDING` and `Unique 55` (findsOneWidget); tap `results-load-more` → `find.text('Unique 55')` still findsOneWidget.
- "targets are ≥ 44 px and labelled" — after expanding row 7: `meetsGuideline(iOSTapTargetGuideline)` and `meetsGuideline(labeledTapTargetGuideline)` both pass.
- "search and category menu change the query" — enter `sql` in `results-search`, pump 299 ms → `keys.last.filters.q == ''`, pump 2 ms more → `'sql'`; open `results-category`, tap `Injection / SQLi` → `keys.last.filters.category == 'injection'`.
- "nothing-scanned scan: amber verdict, no switcher" — summary `grade: null, incomplete: true, total: 0, coverageReasons: {'injection': 'no_python_files'}`, coverage `{'injection': 'skipped'}` → `Nothing was scanned: no Python files found`, `find.text('!')` findsOneWidget, `find.textContaining('Fix soon')` findsNothing, `Nothing was checked, so there is nothing to list.` visible.
- "failed scan: escaped error and hint" — `status: 'failed', error: 'archive_too_large\u202E'` → `Scan failed: archive_too_large\\u202E` and `failureHint` text (`The archive was rejected.` prefix).
- **Review Focus 5** "legacy scan renders and Rescan opens New scan without a project" — `fakeScan(projectId: null)`, summary without `coverageReasons`, coverage `{'injection': 'ran', 'mfa': 'skipped'}` → footer `Coverage: 1 ran, 1 skipped`, `find.textContaining('files scanned')` findsNothing (no `files_scanned`); Rescan → `NEW -`.
- "all-handled scan reads as clean" — `fakeSummary(total: 3, byStatus: {'fixed': 2, 'false_positive': 1})` → verdict `Everything here has been handled`, the switcher shows `Done · 3`, the *All* view's `DONE` group lists the three rows.

`finding_row_test.dart`:

```dart
testWidgets('5,000-char title does not overflow and expands in full (Review Focus 1)', (tester) async {
  final title = 'A' * 4990 + 'TAILMARKER';
  final f = fakeFinding(title: title, ruleId: 'Z9', file: 'p' * 300);
  var expanded = false;
  await pumpHost(tester, width: 390, StatefulBuilder(builder: (c, set) => FindingRow(finding: f, expanded: expanded,
      onToggle: () => set(() => expanded = !expanded), onTriage: (_) async {})));
  expect(tester.takeException(), isNull);
  expect(tester.widget<Text>(find.textContaining('TAILMARKER')).maxLines, 2);
  await tester.tap(find.textContaining('TAILMARKER'));
  await tester.pump(const Duration(milliseconds: 300));
  expect(tester.takeException(), isNull);
  expect(tester.widget<Text>(find.textContaining('TAILMARKER').first).maxLines, isNull);
});
testWidgets('meta line: escaped file, line, category; no-file findings say so', ...);   // 'evil\\u202E.py · line 12 · Injection / SQLi', 'no file · Injection / SQLi'
testWidgets('offending lines carry the tint border', ...);  // Key('code-line-12') decoration: left BorderSide color VsColors.light.tint, width 3
testWidgets('reduce motion: the chevron does not animate', ...); // disableAnimations → AnimatedRotation duration Duration.zero
```

`verdict_test.dart`: pure `verdictText` cases — counts null + bySeverity `{'high': 1}` → `1 thing to fix before you share this`; counts `fixSoon: 0, worthALook: 2` → `2 things worth a look — nothing urgent`; `fixSoon: 0, worthALook: 0` → `Everything here has been handled`; clean with `total: 3, byStatus: {'fixed': 3}` → `Everything here has been handled`; clean with total 0 → `Nothing to fix — this scan came back clean`; nothing scanned (`Nothing was scanned: no detector yet`), failed without error (`Scan failed: unknown error`), cancelled.

- [ ] **Step 2: Stubs, RED commit, CI loop** — `ResultsPage` renders an empty `Scaffold`; `verdictText` returns `''`. Commit `test(frontend): DF-05b results page tests (RED)`. Expected: Test FAIL in the four results test files and `app_test.dart` (`/findings/7`).

- [ ] **Step 3: Implement** per Interfaces; delete the detail page and move its helpers/tests as listed.

- [ ] **Step 4: GREEN commit, CI loop** — commit `feat(frontend): DF-05b results-first page with in-place detail and deep links`. Expected: GREEN (every `frontend` step success).

### Task DF-06: Waiting screen — cursor-trailing Sonar loader, glass notifications, percentage pill, live replace

**Files:**
- Create: `frontend/lib/features/scan_progress/{waiting_screen,sonar_loader,glass_toast}.dart`
- Modify: `frontend/lib/features/scan_progress/scan_page.dart` (`ScanPage` becomes the switch: active or seen-active → `WaitingScreen`, else the existing log body; Lottie removed), `frontend/lib/core/models.dart` (`ScanEvent` optional finding fields, `FindingEvent`), `frontend/test/support/fakes.dart` (`ScanEvent findingEvent(int id, {String severity = 'high', String title = 'Finding'})`)
- Test: `frontend/test/features/scan_progress/waiting_screen_test.dart`, `frontend/test/features/scan_progress/sonar_loader_test.dart`, `frontend/test/features/scan_progress/glass_toast_test.dart`; `frontend/test/features/scan_page_test.dart` (drop the Lottie and "goes to findings" cases that DF-06 supersedes; keep log/failed/cancel/escaping cases)

**Interfaces:**
- Consumes: `SonarMark`, `VsPanel(floating: true)` (glass arrives in DF-12), `splitRemediation`, `findingProvider`, `scanProvider`, `ApiClient.cancelScan`, `scansProvider`, `severityLabel`.
- Produces:
  - `ScanEvent` reads the contract's optional `ScanEventOut` fields as nullable members: `type` (`String?`), `findingId` (`int?`, from `finding_id`), `title` (`String?`), `severity` (`String?`), `file` (`String?`), `line` (`int?`); `phase`/`level`/`message` keep their meaning (finding events carry `phase: 'scan'`, `level: 'info'`, `message: title`). `@immutable class FindingEvent { const FindingEvent({required this.findingId, required this.title, required this.severity, this.file, this.line}); }`; `FindingEvent? get ScanEvent.findingEvent` — non-null iff `type == 'finding'` and `findingId != null` (title falls back to `message`, severity to `'info'`).
  - `sonar_loader.dart`: `const Offset kLoaderCursorOffset = Offset(70, 40)`; `const double kLoaderLerp = 0.12`; `const double kLoaderSize = 120`; `const double kLoaderCaptionReserve = 32`; `Offset trailStep(Offset current, Offset target, {double t = kLoaderLerp})` = `current + (target - current) * t`; `Offset clampLoaderCentre(Offset c, Size area)` → x in `[60, w − 60]`, y in `[60, h − 60 − 32]` (degenerate areas clamp to the centre); `String phaseCaption(String phase)` — `queued` "Waiting to start…", `extract` "Unpacking your project…", `inventory` "Looking through your files…", `bandit` "Running Bandit…", `semgrep` "Running Semgrep…", `analyzers` "Running extra checks…", `ai_triage` "Double-checking with the local AI…", `ai_review` "Reviewing with the local AI…", `summary` "Adding it all up…", `done` "Done", else escaped phase; `class TrailingLoaderLayer extends StatefulWidget { const TrailingLoaderLayer({super.key, required this.pointer, required this.progress, required this.caption}); final ValueListenable<Offset?> pointer; }` — `IgnorePointer` + `ExcludeSemantics`; centre starts at the area centre; a `Ticker` (via `SingleTickerProviderStateMixin`) applies `trailStep` once per frame toward `pointer == null ? areaCentre : clampLoaderCentre(pointer + kLoaderCursorOffset)` and stops once within 0.5 px (restarts when `pointer` or the size changes); the mark (`SizedBox(key: Key('sonar-loader'), 120 × 120)` → `SonarMark(size: 120, progress:, dotScale:)`) has the caption (`VsText.secondary`, `secondaryLabel`) under it; the probe dot pulses `dotScale` 1.0 ↔ 1.25 over 1200 ms. Reduce motion: no ticker, no pulse, always centred.
  - `glass_toast.dart`: `const int kMaxVisibleToasts = 4`; `class GlassToast extends ConsumerWidget { const GlassToast({super.key, required this.event, required this.expanded, required this.onTap, required this.onDismiss}); }` — `VsPanel(floating: true)`, width `min(360, screenWidth − 32)`: 32 px tile with `SonarMark(size: 20)` (the logo is the notification icon, spec §4.5) on `pillBackground(severity)`, escaped title (2 lines), meta `'<escaped file> · line <n> · <Severity>'`, `IconButton(Icons.close, tooltip: 'Dismiss')`; expanded → `findingProvider(findingId)`: `why` + first line of `fix`, error → "Details appear when the scan finishes."; slide-in from +24 px x over 250 ms `VsShapes.ease` (none under reduce motion). `class ToastStack extends StatefulWidget { const ToastStack({super.key, required this.events}); final List<FindingEvent> events; }` — newest first, dismissed ids removed, at most 4 shown, then `TextButton(key: Key('toasts-more'))` `'+N more'` toggling to all with label `'Show fewer'`; one expanded at a time.
  - `waiting_screen.dart`: `const Duration kCompleteHold = Duration(milliseconds: 600)`; `class WaitingScreen extends StatefulWidget { const WaitingScreen({super.key, required this.scan, required this.onCancel, this.complete = false}); }` — `Scaffold(backgroundColor: background)` with a transparent `AppBar(leading: AppBackButton(fallback: '/'), title: scan.title)`; body `MouseRegion(onHover: pointer = local position, onExit: pointer = null)` around a `Stack` whose children are, bottom → top: two radial washes (`tint` @ 0.16 centred at (0.15, 0.2), `Color(0xFF0FB5A0)` @ 0.12 centred at (0.85, 0.85), radius 0.6), `Positioned.fill(TrailingLoaderLayer(progress: complete ? 1 : pct / 100, caption: phaseCaption(phase)))`, then every control: `Cancel` top-right (`Key('scan-cancel')`, `VsPanel(floating: true)` button, hidden once `complete`), `ToastStack` under it (events `scan.events.map(findingEvent).whereType()`), `Show step log` bottom-left (`Key('scan-show-log')`, toggles a floating panel with the existing `PhaseStepper` + `EventList`), percentage pill bottom-right (`Key('scan-pill')`: 3 px `LinearProgressIndicator` + `'<pct> %'`, `Semantics(label: 'Scanning <pct> percent')`).
  - `ScanPage` transition rule (decision 10): it remembers `_sawActive`; on a value with `status == 'done'` after `_sawActive` it rebuilds `WaitingScreen(complete: true)`, waits `kCompleteHold`, then `context.replace('/scans/$id/findings')` (if still mounted); `failed`/`cancelled` after `_sawActive` → `context.replace(...)` at once. A first value that is already finished shows the log body (no forward).

- [ ] **Step 1: Write the failing tests**

`sonar_loader_test.dart`:

```dart
test('trail maths', () {
  expect(trailStep(Offset.zero, const Offset(100, 50)), const Offset(12, 6));
  expect(clampLoaderCentre(const Offset(2000, -50), const Size(1000, 700)), const Offset(940, 60));
  expect(clampLoaderCentre(const Offset(500, 9999), const Size(1000, 700)), const Offset(500, 608));
  expect(clampLoaderCentre(const Offset(5, 5), const Size(80, 80)), const Offset(40, 40));
  expect(phaseCaption('extract'), 'Unpacking your project…');
  expect(phaseCaption('bandit'), 'Running Bandit…');
});
```

`waiting_screen_test.dart` — helpers: `ScanSummary running(int pct, {List<ScanEvent> events = const []})` (= `fakeScan(status: 'running', phase: 'extract', progress: pct, events: events)`), `ScanSummary doneScan()`, a `StreamController<ScanSummary> scans` seeded with the first value, and `Future<GoRouter> pumpScan(WidgetTester t, ScanSummary first, {String initial = '/scans/abc', double width = 1200, double height = 900, bool disableAnimations = false})`; routes `stubRoute('/', 'HOME')`, `GoRoute('/scans/:id', → ScanPage)`, `stubRoute('/scans/:id/findings', 'RESULTS')`; `scanProvider` overridden with a `StreamController<ScanSummary>` per test; `apiClientProvider` → `recordingClient(log, (_) => <String, Object?>{})`.

```dart
Future<TestGesture> hover(WidgetTester t, Offset at) async {
  final g = await t.createGesture(kind: PointerDeviceKind.mouse);
  await g.addPointer(location: at);
  await g.moveTo(at);
  return g;
}
Offset loader(WidgetTester t) => t.getCenter(find.byKey(const Key('sonar-loader')));

testWidgets('loader trails the cursor at +70,+40 easing 12 % per frame, then drifts home', (tester) async {
  await pumpScan(tester, running(40));
  final home = loader(tester);
  final g = await hover(tester, const Offset(600, 400));
  const target = Offset(670, 440);
  await tester.pump(const Duration(milliseconds: 16));
  final ratio = (target - loader(tester)).distance / (target - home).distance;
  expect(ratio, closeTo(0.88, 0.01));
  for (var i = 0; i < 120; i++) await tester.pump(const Duration(milliseconds: 16));
  expect((loader(tester) - target).distance, lessThan(1));
  await g.removePointer();
  for (var i = 0; i < 120; i++) await tester.pump(const Duration(milliseconds: 16));
  expect((loader(tester) - home).distance, lessThan(1));
});

testWidgets('loader sits below every control: Cancel stays tappable under it', (tester) async {
  await pumpScan(tester, running(40));
  final cancel = tester.getCenter(find.byKey(const Key('scan-cancel')));
  await hover(tester, cancel - kLoaderCursorOffset);
  for (var i = 0; i < 120; i++) await tester.pump(const Duration(milliseconds: 16));
  expect(tester.getRect(find.byKey(const Key('sonar-loader'))).overlaps(tester.getRect(find.byKey(const Key('scan-cancel')))), isTrue);
  await tester.tap(find.byKey(const Key('scan-cancel')));
  await tester.pump();
  expect(log.single.method, 'POST');
  expect(log.single.url.path, '/api/scans/abc/cancel');
});

testWidgets('done seen live: completes, holds 600 ms, then replaces the waiting screen', (tester) async {
  final r = await pumpScan(tester, running(90), initial: '/');
  r.push('/scans/abc');
  await tester.pump();
  scans.add(doneScan());
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 599));
  expect(locationOf(r), '/scans/abc');
  await tester.pump(const Duration(milliseconds: 2));
  expect(locationOf(r), '/scans/abc/findings');
  r.pop();
  await tester.pump();
  expect(locationOf(r), '/'); // the waiting screen is gone from history
});

testWidgets('failed seen live replaces at once', ...);         // add failed → after pump(): '/scans/abc/findings'
testWidgets('reduce motion: loader stays centred', (tester) async {
  await pumpScan(tester, running(40), disableAnimations: true);
  final home = loader(tester);
  await hover(tester, const Offset(300, 200));
  for (var i = 0; i < 30; i++) await tester.pump(const Duration(milliseconds: 16));
  expect(loader(tester), home);
});
testWidgets('799 px: controls tappable over the loader, loader clamped (Review Focus 4)', (tester) async {
  await pumpScan(tester, running(40, events: [for (var i = 1; i <= 2; i++) findingEvent(i)]), width: 799, height: 600);
  final body = tester.getRect(find.byType(WaitingScreen));
  final logButton = tester.getCenter(find.byKey(const Key('scan-show-log')));
  await hover(tester, logButton - kLoaderCursorOffset);
  for (var i = 0; i < 120; i++) await tester.pump(const Duration(milliseconds: 16));
  final mark = tester.getRect(find.byKey(const Key('sonar-loader')));
  expect(body.contains(mark.topLeft) && body.contains(mark.bottomRight), isTrue); // clamped inside the body
  expect(mark.overlaps(tester.getRect(find.byKey(const Key('scan-show-log')))), isTrue);
  expect(find.text('40 %'), findsOneWidget);
  await tester.tap(find.byKey(const Key('scan-show-log')));
  await tester.pump(const Duration(milliseconds: 300));
  expect(find.text('Extract'), findsOneWidget); // the step log opened through the loader
  await tester.tap(find.byKey(const Key('scan-cancel')));
  await tester.pump();
  expect(log.single.url.path, '/api/scans/abc/cancel');
  expect(tester.getSize(find.byType(GlassToast).first).width, lessThanOrEqualTo(799 - 32));
});
```

`glass_toast_test.dart`:

```dart
testWidgets('at most four toasts, newest first, "+N more"; dismiss and expand', (tester) async {
  final events = [for (var i = 1; i <= 6; i++) FindingEvent(findingId: i, title: 'Finding $i', severity: 'high', file: 'app.py', line: i)];
  await pumpHost(tester, ToastStack(events: events),
      overrides: [findingProvider.overrideWith((ref, id) async => fakeFinding(id: id))]);
  expect([for (var i = 6; i >= 3; i--) find.text('Finding $i')], everyElement(findsOneWidget));
  expect(find.text('Finding 2'), findsNothing);
  expect(find.text('+2 more'), findsOneWidget);
  expect(find.text('app.py · line 6 · High'), findsOneWidget);
  await tester.tap(find.byTooltip('Dismiss').first);
  await tester.pump(const Duration(milliseconds: 300));
  expect(find.text('Finding 6'), findsNothing);
  expect(find.text('Finding 2'), findsOneWidget);
  expect(find.text('+1 more'), findsOneWidget);
  await tester.tap(find.text('+1 more'));
  await tester.pump(const Duration(milliseconds: 300));
  expect(find.text('Finding 1'), findsOneWidget);
  expect(find.text('Show fewer'), findsOneWidget);
  await tester.tap(find.text('Finding 5'));
  await tester.pump();
  await tester.pump();
  expect(find.text('Use query parameters instead of f-strings.'), findsOneWidget);
});
testWidgets('toast text is escaped', ...);                     // title 'x\u202Ey' → 'x\\u202Ey'; file 'a\u0000.py' → 'a\\u0000.py · line 1 · High'
testWidgets('reduce motion: toasts appear without sliding', ...); // getTopLeft equal at pump(0) and pump(300 ms)
```

`ScanEvent` model test (append to `models_test.dart`): `{'ts': '2026-10-29T10:00:00Z', 'phase': 'scan', 'level': 'info', 'message': 'T', 'type': 'finding', 'finding_id': 9, 'title': 'T', 'severity': 'low', 'file': 'a.py', 'line': 3}` → `findingEvent!.findingId == 9`, `line == 3`, `title == 'T'`; `{'type': 'finding', 'message': 'x'}` without `finding_id` → `findingEvent == null`; a plain log event (no `type`) → `type == null`, `findingEvent == null`.

- [ ] **Step 2: Stubs, RED commit, CI loop** — `WaitingScreen` returns the old body, `trailStep` returns `current`, `ToastStack` shows nothing. Commit `test(frontend): DF-06 waiting screen tests (RED)`. Expected: Test FAIL in the three new files and the `ScanEvent` model test.

- [ ] **Step 3: Implement** per Interfaces.

- [ ] **Step 4: GREEN commit, CI loop** — commit `feat(frontend): DF-06 waiting screen with trailing Sonar loader and live finding toasts`. Expected: GREEN (every `frontend` step success).

### Task DF-07: Step log in the status vocabulary (skipped = amber "–" + reason; never all-green when incomplete)

**Files:**
- Create: `frontend/lib/features/scan_progress/step_log.dart` (`stepViews`, restyled `PhaseStepper`, `EventList`, `ScanFailureCard` moved here, `StepLogPage`)
- Modify: `frontend/lib/features/scan_progress/scan_page.dart` (finished-on-arrival → `StepLogPage`; `WaitingScreen`'s log panel uses the new `PhaseStepper(scan:)`)
- Test: `frontend/test/features/scan_progress/step_log_test.dart`; `frontend/test/features/scan_page_test.dart` (update `PhaseStepper(phase:, status:)` uses to `PhaseStepper(scan:)`)

**Interfaces:**
- Consumes: `kScanPagePhases`, `phaseStepIndex`, `phaseLabel`, `ScanSummary.incompleteReason`, `StatusTile.forScan`, `StatusLabel`, `failureHint`, `VsColors`, `VsPanel`.
- Produces:
  - `enum StepState { done, skipped, failed, cancelled, active, pending }`; `@immutable class StepView { const StepView({required this.phase, required this.label, required this.state, this.reason}); final String phase, label; final StepState state; final String? reason; }`
  - `List<StepView> stepViews(ScanSummary scan)` over `kScanPagePhases`: queued/running → before current done, current active, after pending; done → all done except `bandit`, which is `skipped` with `reason: 'skipped: ${scan.incompleteReason ?? 'nothing could run'}'` when `summary == null || summary.isIncomplete`; failed → before current done, current failed (`reason`: escaped first line of `error`), after pending; cancelled → current cancelled, after pending.
  - `class PhaseStepper extends StatelessWidget { const PhaseStepper({super.key, required this.scan}); }` — per step a 32 px circle: done `Icons.check_rounded` `ok` on `fixBackground`; skipped `–` text `amberText` on `amberBackground`; failed `Icons.close_rounded` `critical` on `failedBackground`; cancelled `Icons.stop_rounded` `secondaryLabel`; active `SonarMark(size: 24, progress: pct / 100)`; pending a 2 px `separator` outline with the step number in `tertiaryText`; label `phaseLabel` (`VsText.caption`) and, when present, the reason under it (`VsText.caption`, `amberText`/`criticalText`, max 2 lines). Each step `Semantics(label: '<label>: <state word>[, <reason>]')`.
  - `class StepLogPage extends StatelessWidget { const StepLogPage({super.key, required this.scan}); }` — `AppBar(leading: AppBackButton(fallback: '/'), title: 'Step log')`; header `VsPanel` with `StatusTile.forScan`, `StatusLabel`, and `View results` (`Key('log-view-results')`: `canPop` → `pop()`, else `context.replace('/scans/<id>/findings')`); `PhaseStepper`; `ScanFailureCard` for failed/cancelled (restyled: `failedBackground`/`criticalText`); `EventList` (newest first; level glyphs: error `Icons.close_rounded` `critical`, warn `!` `amberText`, info `Icons.info_outline` `secondaryLabel`; messages escaped).

- [ ] **Step 1: Write the failing tests**

```dart
List<StepState> states(ScanSummary s) => stepViews(s).map((v) => v.state).toList();
const S = StepState.values; // done, skipped, failed, cancelled, active, pending

test('running: done → active → pending', () {
  expect(states(fakeScan(status: 'running', phase: 'bandit')),
      [StepState.done, StepState.done, StepState.done, StepState.active, StepState.pending, StepState.pending]);
});
test('incomplete done scan is never all green; the skip carries its reason', () {
  final s = fakeScan(status: 'done', phase: 'done', progress: 100, coverage: const {'injection': 'skipped'},
      summary: fakeSummary(grade: null, incomplete: true, total: 0, coverageReasons: const {'injection': 'no_python_files'}));
  final views = stepViews(s);
  expect(views.every((v) => v.state == StepState.done), isFalse);
  final bandit = views.singleWhere((v) => v.phase == 'bandit');
  expect(bandit.state, StepState.skipped);
  expect(bandit.reason, 'skipped: no Python files found');
});
test('Bandit unavailable reads as a skip with the setup hint', () {
  final s = fakeScan(status: 'done', phase: 'done', coverage: const {'injection': 'skipped'},
      summary: fakeSummary(grade: null, incomplete: true, total: 0, coverageReasons: const {'injection': 'scanner_unavailable'}));
  expect(stepViews(s).singleWhere((v) => v.phase == 'bandit').reason, 'skipped: Bandit unavailable — run setup again');
});
test('complete done scan: all done', () {
  expect(states(fakeScan(status: 'done', phase: 'done', summary: fakeSummary())), everyElement(StepState.done));
});
test('failed and cancelled mark the current step', () {
  final f = stepViews(fakeScan(status: 'failed', phase: 'bandit', error: 'Bandit crashed\nTraceback…'));
  expect(f.map((v) => v.state).toList(), [S[0], S[0], S[0], StepState.failed, S[5], S[5]]);
  expect(f[3].reason, 'Bandit crashed');
  expect(stepViews(fakeScan(status: 'cancelled', phase: 'extract'))[1].state, StepState.cancelled);
});

testWidgets('deep link onto an incomplete scan shows the log with the amber skip and does not forward', (tester) async {
  final r = await pumpRouted(tester, initial: '/scans/abc', routes: scanRoutes, overrides: [
    scanProvider.overrideWith((ref, id) => Stream.value(incompleteDone)),
  ]);
  expect(locationOf(r), '/scans/abc');
  expect(find.text('–'), findsOneWidget);
  expect(find.text('skipped: no Python files found'), findsOneWidget);
  expect(find.text('Nothing scanned'), findsOneWidget);
  await tester.tap(find.byKey(const Key('log-view-results')));
  await tester.pump();
  expect(locationOf(r), '/scans/abc/findings');
  expect(r.canPop(), isFalse); // replaced, not stacked
});
testWidgets('opened from results, View results pops back', (tester) async {
  final r = await pumpRouted(tester, initial: '/scans/abc/findings', routes: scanRoutes, overrides: [...]);
  r.push('/scans/abc');
  await tester.pump();
  await tester.tap(find.byKey(const Key('log-view-results')));
  await tester.pump();
  expect(locationOf(r), '/scans/abc/findings');
  expect(r.canPop(), isFalse);
});
```

(`scanRoutes` = `GoRoute('/scans/:id', → ScanPage)`, `stubRoute('/scans/:id/findings', 'RESULTS')`, `stubRoute('/', 'HOME')`; `incompleteDone` = the scan from the second unit test.)

- [ ] **Step 2: Stubs, RED commit, CI loop** — `stepViews` returns all `pending`; `StepLogPage` = old body. Commit `test(frontend): DF-07 step log vocabulary tests (RED)`. Expected: Test FAIL in `step_log_test.dart`.

- [ ] **Step 3: Implement** per Interfaces (the `const S` alias is test-only).

- [ ] **Step 4: GREEN commit, CI loop** — commit `feat(frontend): DF-07 step log speaks the status vocabulary`. Expected: GREEN (every `frontend` step success).

### Task DF-08: Home — greeting, drop zone (200 MB), At a glance (3 cards), recent scans

(The 200 MB limit and oversize copy move here from DF-10 because Home and New scan share `NewScanController`; the sparkline moves here from DF-09 because the Grade-trend card needs it.)

**Files:**
- Create: `frontend/lib/features/dashboard/at_a_glance.dart`, `frontend/lib/features/scan_new/archive_drop_zone.dart` (extracted `_DropZone` + `DropTarget` + picker wiring), `frontend/lib/features/projects/sparkline.dart`
- Modify: `frontend/lib/features/dashboard/dashboard_page.dart` (rewrite; `HealthBanner` kept, Lottie empty state, hero card, FAB and old `GradeRing`/`SeverityBars` removed), `frontend/lib/features/scan_new/new_scan_page.dart` (uses `ArchiveDropZone`; `kMaxUploadBytes = 200 * 1024 * 1024`; new copy), `frontend/lib/core/models.dart` (`TopRule`, `StatsOverview`), `frontend/lib/core/api_client.dart` (`statsOverview()`), `frontend/lib/core/providers.dart` (`statsOverviewProvider`), `frontend/lib/core/format.dart` (`greetingFor`), `frontend/lib/core/families.dart` (`FamilyCount`, `topFamilies`), `frontend/lib/core/status.dart` (`gradeRank`, `gradeDelta`, `projectGradeDelta`), `frontend/test/support/fakes.dart` (`fakeStats`)
- Test: `frontend/test/features/dashboard_page_test.dart` (rewrite), `frontend/test/features/sparkline_test.dart`, `frontend/test/core/format_test.dart`, `frontend/test/core/families_test.dart`, `frontend/test/core/api_client_test.dart`, `frontend/test/features/new_scan_page_test.dart` (limit/copy updates)

**Interfaces:**
- Consumes: `clockProvider`, `appearanceProvider.displayName`, `projectsProvider`, `scansProvider`, `healthProvider`, `newScanControllerProvider`, `StatusTile`, `StatusLabel`, `scanRoute`, `familyFor`, `VsPanel`.
- Produces:
  - `@immutable class TopRule { ruleId, scanner, count, title }` (`rule_id, scanner, count, title`); `@immutable class StatsOverview { hasScans (bool), openBySeverity (Map<String, int>), fixedLast7Days (int), topRules (List<TopRule>), projectCount (int), bestGrade (String?), worstGrade (String?) }` from `has_scans, open_by_severity, fixed_last_7_days, top_rules, projects{count, best_grade, worst_grade}`; `Future<StatsOverview> ApiClient.statsOverview()` → `GET /api/stats/overview`; `final statsOverviewProvider = FutureProvider.autoDispose<StatsOverview>`.
  - `String greetingFor(DateTime local, String displayName)` — hour 5–11 "Good morning", 12–17 "Good afternoon", otherwise "Good evening"; a non-blank name appends `', <escaped trimmed name>'`.
  - `@immutable class FamilyCount { const FamilyCount({required this.id, required this.title, required this.count}); }`; `List<FamilyCount> topFamilies(List<TopRule> rules, {int max = 3})` — group by `familyFor(ruleId)?.id ?? 'rule:<ruleId>'` (title = family title or escaped rule title), sum counts, sort count desc then title, take `max`.
  - `int? gradeRank(String? g)` (A 4 … F 0, else null); `int? gradeDelta(List<String?> grades)` = rank(last non-null) − rank(first non-null), null with < 2 non-null grades (sparkline shape only); `int? projectGradeDelta(Project p)` = `gradeRank(p.latestGrade) − gradeRank(p.firstGrade)` (server `first_grade`, not the ≤ 8 capped `grades` list — cross-plan ruling), null when either is null.
  - `List<Offset?> sparklinePoints(List<String?> grades, Size size)` — x evenly spaced (single point centred), y = `size.height * (1 − rank / 4)` with 3 px inset, null grade → null; `class Sparkline extends StatelessWidget { const Sparkline({super.key, required this.grades, this.size = const Size(96, 28)}); }` — `CustomPaint` path broken at nulls, a 3 px hollow `tertiaryLabel` tick on the baseline for each null (gap marker), dots in `tint`; `Semantics(label: 'Grades: D, not graded, B')`.
  - `archive_drop_zone.dart`: `const String kDropTitle = 'Drop a project zip here to scan it'`, `kChooseFile = 'or choose a file'`, `kDropLimits = 'up to 200 MB · nothing leaves this computer'`, `kDropZoneSentence = 'Drop a project zip here to scan it · or choose a file · up to 200 MB · nothing leaves this computer'` (spec §9.1 verbatim, the zone's semantics label); `const String kOversizeAdvice = 'Zip only your source folder; skip node_modules, .venv, .git and build output'` (verbatim); `String tooLargeMessage(int size)` → `'That file is ${formatBytes(size)}, over the 200 MB limit. $kOversizeAdvice'` (moved out of `new_scan_page.dart`, which imports it; `kLimitsText` is deleted); `class ArchiveDropZone extends StatefulWidget { const ArchiveDropZone({super.key, required this.onPicked, required this.onError, this.file, this.onClear, this.enabled = true}); final void Function(PickedArchive file) onPicked; final void Function(String message) onError; }` (owns drag state, `FilePicker` and `DropTarget`; the old "drop a single archive" / unreadable messages pass through `onError`).
  - Home (`DashboardPage`): greeting (`VsText.title`), `HealthBanner`, `ArchiveDropZone` (`onPicked`: `controller.pick(file)`; if the controller has no error afterwards → `context.go('/scan/new')`; otherwise the error renders inline under the zone, `Key('home-drop-error')`), **At a glance** (`Key('at-a-glance')`, group label `AT A GLANCE`) only when `statsOverviewProvider` has data with `hasScans == true` (hidden while loading and on error), then **Recent scans** (`RECENT SCANS`, ≤ 10 rows: `StatusTile.forScan`, `scan.title`, `StatusLabel`, `relativeTime(createdAt)`; tap → `context.push(scanRoute(id, status))`). Empty scan list → only greeting + zone + "Your scans will appear here."
  - Cards (`at_a_glance.dart`, each a 44 px+ tappable `VsPanel`): **Still open across your projects** — non-zero `openBySeverity` as `'1 critical · 2 high · 3 low'` (all zero → `'Nothing open'`), then `'<n> fixed since last week'`; tap → `/projects`. **Grade trend** — projects with ≥ 2 non-null grades: none → `'<count> project(s) · best <b> · worst <w>'` (`—` for null); else the first such project (server order): its title, `Sparkline(grades)`, and `'+1 other improving'` / `'+N others improving'` for other projects with `projectGradeDelta > 0` (omitted at 0); tap → `/projects`. **What you run into most** — `topFamilies(stats.topRules)` as labelled bars (title, count, `LinearProgressIndicator` relative to the largest); each bar tap → `context.push('/patterns/<id>')`; none → `'Nothing open right now'`.

- [ ] **Step 1: Write the failing tests**

```dart
// format_test.dart
test('greetingFor uses the browser clock and an optional name', () {
  expect(greetingFor(DateTime(2026, 10, 29, 8), ''), 'Good morning');
  expect(greetingFor(DateTime(2026, 10, 29, 5), ''), 'Good morning');
  expect(greetingFor(DateTime(2026, 10, 29, 12), 'Ali'), 'Good afternoon, Ali');
  expect(greetingFor(DateTime(2026, 10, 29, 17, 59), ''), 'Good afternoon');
  expect(greetingFor(DateTime(2026, 10, 29, 21), '  '), 'Good evening');
  expect(greetingFor(DateTime(2026, 10, 29, 3), ''), 'Good evening');
});

// families_test.dart
test('topFamilies aggregates rule ids into families', () {
  final top = topFamilies(const [TopRule(ruleId: 'B608', scanner: 'bandit', count: 3, title: 'x'),
    TopRule(ruleId: 'B611', scanner: 'bandit', count: 2, title: 'x'), TopRule(ruleId: 'B602', scanner: 'bandit', count: 4, title: 'x'),
    TopRule(ruleId: 'B105', scanner: 'bandit', count: 1, title: 'x'), TopRule(ruleId: 'Z1', scanner: 'semgrep', count: 5, title: 'Weird\u202E')]);
  expect(top.map((f) => (f.id, f.title, f.count)).toList(), [
    ('sql_injection', 'SQL built from strings', 5), ('rule:Z1', 'Weird\\u202E', 5), ('shell_injection', 'Shell commands built from input', 4)]);
});

// sparkline_test.dart
test('null grades leave gaps; better grades sit higher', () {
  final p = sparklinePoints(const ['D', null, 'B'], const Size(96, 28));
  expect(p[1], isNull);
  expect(p[0]!.dx, lessThan(p[2]!.dx));
  expect(p[2]!.dy, lessThan(p[0]!.dy));
  expect(sparklinePoints(const ['A'], const Size(96, 28)).single!.dx, 48);
  expect(gradeDelta(const ['D', null, 'B']), 2);
  expect(gradeDelta(const [null, 'C']), isNull);
  // > 8 scans: the capped list starts at B, but first_grade is F
  expect(projectGradeDelta(fakeProject(grades: List.filled(8, 'B'), firstGrade: 'F', latestGrade: 'B')), 4);
  expect(projectGradeDelta(fakeProject(firstGrade: null, latestGrade: 'B')), isNull);
});
testWidgets('sparkline announces its grades', ...); // Semantics label 'Grades: D, not graded, B'
```

`dashboard_page_test.dart` (routes `GoRoute('/', → DashboardPage)`, `stubRoute('/scan/new', 'NEW')`, `stubRoute('/projects', 'PROJECTS')`, `stubRoute('/patterns/:family', …)` showing `PATTERN <family>`, `stubRoute('/scans/:id', 'LOG')`, `stubRoute('/scans/:id/findings', 'RESULTS')`; `clockProvider` → `() => DateTime(2026, 10, 29, 9)`; helper `Future<GoRouter> pumpHome(WidgetTester t, {AppSettings? settings, StatsOverview? stats, List<Project>? projects, List<ScanSummary> scans = const []})` overriding `settingsProvider`, `statsOverviewProvider`, `projectsProvider`, `scansProvider`, `healthProvider`; `fakeStats({bool hasScans = true, Map<String, int> open = const {'high': 1}, int fixed = 0, List<TopRule> top = const [], int projectCount = 1, String? best = 'B', String? worst = 'B'})`):

```dart
testWidgets('greeting escapes a bidi display name (Review Focus 3)', (tester) async {
  await pumpHome(tester, settings: fakeSettings(displayName: 'Ali\u202Egnp.exe'));
  expect(find.text('Good morning, Ali\\u202Egnp.exe'), findsOneWidget);
});
testWidgets('At a glance is hidden until a scan has finished', (tester) async {
  await pumpHome(tester, stats: fakeStats(hasScans: false));
  expect(find.byKey(const Key('at-a-glance')), findsNothing);
  expect(find.bySemanticsLabel(kDropZoneSentence), findsOneWidget);
});
testWidgets('open findings and fixed-since-last-week', (tester) async {
  await pumpHome(tester, stats: fakeStats(open: const {'critical': 1, 'high': 2, 'medium': 0, 'low': 3, 'info': 0}, fixed: 4));
  expect(find.text('1 critical · 2 high · 3 low'), findsOneWidget);
  expect(find.text('4 fixed since last week'), findsOneWidget);
});
testWidgets('grade trend: one scan per project → best/worst summary', (tester) async {
  await pumpHome(tester, stats: fakeStats(projectCount: 3, best: 'B', worst: 'D'), projects: [
    fakeProject(id: 'a', grades: const ['B']), fakeProject(id: 'b', grades: const ['D']), fakeProject(id: 'c', grades: const [])]);
  expect(find.text('3 projects · best B · worst D'), findsOneWidget);
});
testWidgets('grade trend: rescans → featured project, sparkline, others improving; tap → Projects', (tester) async {
  final r = await pumpHome(tester, projects: [fakeProject(id: 'a', name: 'flask-vibe', grades: const ['D', 'C', 'B']),
    fakeProject(id: 'b', name: 'two', grades: const ['F', 'D'], firstGrade: 'F', latestGrade: 'D'),
    fakeProject(id: 'c', name: 'three', grades: const ['B', 'C'], firstGrade: 'B', latestGrade: 'C')]);
  expect(find.text('flask-vibe'), findsWidgets);
  expect(find.bySemanticsLabel('Grades: D, C, B'), findsOneWidget);
  expect(find.text('+1 other improving'), findsOneWidget);
  await tester.tap(find.text('+1 other improving'));
  await tester.pump(const Duration(milliseconds: 300));
  expect(locationOf(r), '/projects');
});
testWidgets('top families open the pattern explainer', (tester) async {
  final r = await pumpHome(tester, stats: fakeStats(top: const [TopRule(ruleId: 'B608', scanner: 'bandit', count: 3, title: 'x')]));
  await tester.tap(find.text('SQL built from strings'));
  await tester.pump(const Duration(milliseconds: 300));
  expect(locationOf(r), '/patterns/sql_injection');
});
testWidgets('drop: 200 MB accepted and opens New scan; 1 byte more shows the oversize advice inline', (tester) async {
  final r = await pumpHome(tester);
  final zone = tester.widget<ArchiveDropZone>(find.byType(ArchiveDropZone));
  zone.onPicked(PickedArchive(name: 'big.zip', size: 200 * 1024 * 1024 + 1, read: () async => Uint8List(0)));
  await tester.pump();
  expect(locationOf(r), '/');
  expect(find.descendant(of: find.byKey(const Key('home-drop-error')), matching: find.textContaining(kOversizeAdvice)), findsOneWidget);
  zone.onPicked(PickedArchive(name: 'ok.zip', size: 200 * 1024 * 1024, read: () async => Uint8List(0)));
  await tester.pump(const Duration(milliseconds: 300));
  expect(locationOf(r), '/scan/new');
});
testWidgets('recent scans speak the vocabulary and open the right page', ...);
// rows: done incomplete ('Nothing scanned' + 'no Python files found'), running 42 % ('Scanning · 42 %');
// tap the done row → '/scans/d1/findings'; tap the running row → '/scans/r1'; router.pop() → '/'.
testWidgets('stats endpoint failing hides At a glance quietly', ...); // statsOverviewProvider throws → no 'at-a-glance', no error text
```

`api_client_test.dart`: `statsOverview()` → `GET /api/stats/overview`; parses `{'has_scans': true, 'open_by_severity': {'critical': 1}, 'fixed_last_7_days': 2, 'top_rules': [{'rule_id': 'B608', 'scanner': 'bandit', 'count': 3, 'title': 'SQL'}], 'projects': {'count': 2, 'best_grade': 'B', 'worst_grade': null}}`. `new_scan_page_test.dart`: replace the 50 MB cases with `kMaxUploadBytes == 209715200`, `tooLargeMessage(209715201)` contains `kOversizeAdvice` and `'over the 200 MB limit'`.

- [ ] **Step 2: Stubs, RED commit, CI loop** — commit `test(frontend): DF-08 home, at-a-glance, sparkline tests (RED)`. Expected: Test FAIL in the listed files.

- [ ] **Step 3: Implement** per Interfaces.

- [ ] **Step 4: GREEN commit, CI loop** — commit `feat(frontend): DF-08 home with greeting, drop zone, at a glance and recent scans`. Expected: GREEN (every `frontend` step success).

### Task DF-09: Projects — list, detail, rename, merge, Rescan

**Files:**
- Create: `frontend/lib/features/projects/{projects_page,project_detail_page,project_dialogs}.dart`
- Modify: `frontend/lib/app.dart` (routes `/projects` → `ProjectsPage`, `/projects/:id` → `ProjectDetailPage`), `frontend/lib/core/models.dart` (`ProjectDetail`, `hasForbiddenControls`), `frontend/lib/core/api_client.dart` (`project`, `renameProject`, `mergeProject`), `frontend/lib/core/providers.dart` (`projectProvider`)
- Test: `frontend/test/features/projects_page_test.dart`, `frontend/test/features/project_detail_page_test.dart`, `frontend/test/core/api_client_test.dart`

**Interfaces:**
- Consumes: `Project`, `projectsProvider`, `projectStateOf`, `StatusTile`, `StatusLabel`, `Sparkline`, `projectGradeDelta`, `relativeTime`, `scanRoute`, `escapeControlChars`, `VsPanel`, `AppBackButton`.
- Produces:
  - `@immutable class ProjectDetail { const ProjectDetail({required this.project, required this.scans}); final Project project; final List<ScanSummary> scans; factory ProjectDetail.fromJson(Map<String, Object?> json); }` (the `ProjectOut` keys plus `scans`).
  - `ApiClient`: `Future<ProjectDetail> project(String id)` → `GET /api/projects/{id}`; `Future<Project> renameProject(String id, String name)` → `PATCH /api/projects/{id}` body `{"name": name}`; `Future<Project> mergeProject(String intoId, {required String from})` → `POST /api/projects/{intoId}/merge` body `{"from": from}`. All ids through `_seg`.
  - `final projectProvider = FutureProvider.autoDispose.family<ProjectDetail, String>`.
  - `String? changeSinceFirst(Project p)` — `projectGradeDelta(p)` (from `firstGrade`/`latestGrade`, never the capped `grades` list): > 0 → `'Improved <firstGrade> → <latestGrade>'`, < 0 → `'Worse <firstGrade> → <latestGrade>'`, 0 → `'No change (<latestGrade>)'`, null → null (words, not colour, carry the meaning; arrow `Icons.trending_up/down/flat` beside).
  - `bool hasForbiddenControls(String s)` in `lib/core/models.dart` next to `escapeControlChars`, sharing its two patterns (`_unsafeChars`, `_tagChars`), which cover exactly the contract's forbidden set: U+0000–001F, U+007F–009F, U+061C, U+200B–200F, U+2028–202E, U+2060–206F, U+FEFF, U+E0000–E007F (cross-plan ruling: one rule in both lanes).
  - `String? validateProjectName(String name)` — trimmed; empty → `'Enter a name.'`; `trimmed.runes.length > 80` → `'Use at most 80 characters.'`; `hasForbiddenControls(name)` → `'Names can’t contain control or direction characters.'`; else null.
  - `ProjectsPage`: `AppBar` title "Projects" + `AppBackButton(fallback: '/')`; one `VsPanel` row per project (`Key('project-<id>')`): `StatusTile(state: projectStateOf(p) ?? ScanState.cancelled, grade: p.latestGrade)`, `p.title`, `Sparkline(p.grades)`, `changeSinceFirst`, `'Last scanned <relativeTime>'`, **Rescan** (`Key('project-rescan-<id>')`) → `context.push('/scan/new?project=<encoded id>')`; row tap → `context.push('/projects/<id>')`. Empty → "Projects appear after your first scan." Error → `ErrorCard` with retry.
  - `ProjectDetailPage({required String projectId})`: a 404 from `projectProvider` (deleted or merged-away project — also what a stale sidebar shortcut opens) shows `ErrorCard(title: 'This project no longer exists')` with a `FilledButton` **All projects** (`Key('project-gone')`) → `context.go('/projects')`; other errors show the escaped API message with retry. Header with `title`, **Rename** (`Key('project-rename')`) and **Merge into…** (`Key('project-merge')`, the only merge path — no drag-to-merge) and **Rescan**; scans newest first as rows (`StatusTile.forScan`, `StatusLabel`, relative time) → `context.push(scanRoute(id, status))`.
  - `project_dialogs.dart`: `Future<String?> showRenameDialog(BuildContext c, {required String current})` (TextField `Key('rename-field')`, `maxLength: 80`, inline `validateProjectName` error, **Save** `Key('rename-save')`); `Future<Project?> showMergeDialog(BuildContext c, {required Project source, required List<Project> others})` (radio list of the other projects by title, **Merge** `Key('merge-confirm')` enabled once one is chosen, explanatory line `'Scans from <source> move into the project you pick. Future uploads named <source> land there too.'`). On rename: `renameProject` → `ref.invalidate(projectProvider(id))`, `ref.invalidate(projectsProvider)`; a 409 shows the API message inline in the dialog (escaped). On merge into T: `mergeProject(T.id, from: source.id)` → invalidate both providers → `context.replace('/projects/<T.id>')`; a failed merge (`ApiException`, e.g. 404/409) keeps the dialog open and shows the escaped `display` inline, without navigating (the source no longer exists, so it must leave history).

- [ ] **Step 1: Write the failing tests**

```dart
// projects_page_test.dart (routes: ProjectsPage at /projects, ProjectDetailPage at /projects/:id,
// GoRoute('/scan/new', builder: (_, s) => Text('NEW ${s.uri.queryParameters['project'] ?? '-'}')), stubRoute('/', 'HOME'))
testWidgets('list shows tile, sparkline, change in words, last scanned; Rescan preselects', (tester) async {
  final r = await pumpRouted(tester, initial: '/projects', routes: routes, overrides: [
    projectsProvider.overrideWith((ref) async => [fakeProject(id: 'p1', name: 'flask-vibe', grades: const ['D', null, 'B'], latestGrade: 'B'),
      fakeProject(id: 'p 2', name: 'evil\u202Ename', grades: const ['C'], latestGrade: 'C')])]);
  expect(find.text('flask-vibe'), findsOneWidget);
  expect(find.text('evil\\u202Ename'), findsOneWidget);
  expect(find.text('Improved D → B'), findsOneWidget);
  expect(find.bySemanticsLabel('Grades: D, not graded, B'), findsOneWidget);
  await tester.tap(find.byKey(const Key('project-rescan-p 2')));
  await tester.pump(const Duration(milliseconds: 300));
  expect(find.text('NEW p 2'), findsOneWidget); // id round-trips through the query encoding
});
test('changeSinceFirst and validateProjectName', () {
  expect(changeSinceFirst(fakeProject(firstGrade: 'B', latestGrade: 'D')), 'Worse B → D');
  expect(changeSinceFirst(fakeProject(firstGrade: 'C', latestGrade: 'C')), 'No change (C)');
  expect(changeSinceFirst(fakeProject(firstGrade: null, latestGrade: 'C')), isNull);
  // 12 scans: the capped grades list holds only the last 8 (all B); first_grade F still drives the change
  expect(changeSinceFirst(fakeProject(grades: List.filled(8, 'B'), firstGrade: 'F', latestGrade: 'B')), 'Improved F → B');
  expect(validateProjectName('  '), 'Enter a name.');
  expect(validateProjectName('x' * 81), 'Use at most 80 characters.');
  expect(validateProjectName('😀' * 80), isNull);       // 80 code points, 160 UTF-16 units
  expect(validateProjectName('😀' * 81), 'Use at most 80 characters.');
  expect(validateProjectName('a\u202Eb'), 'Names can’t contain control or direction characters.');
  expect(validateProjectName('flask-vibe'), isNull);
});

// project_detail_page_test.dart
testWidgets('rename PATCHes the trimmed name and refreshes', (tester) async { /* recordingClient → projectJson(name: 'Shop') */
  await tester.tap(find.byKey(const Key('project-rename')));
  await tester.pump();
  await tester.enterText(find.byKey(const Key('rename-field')), '  Shop  ');
  await tester.tap(find.byKey(const Key('rename-save')));
  await tester.pump();
  expect(log.single.method, 'PATCH');
  expect(log.single.url.path, '/api/projects/p1');
  expect(jsonDecode(log.single.body), {'name': 'Shop'});
  expect(detailCalls, 2); // projectProvider re-fetched (detailCalls counts its builds)
});
testWidgets('rename refuses control characters without a request', ...); // enter 'a\u0007b' → error text, log empty
testWidgets('rename conflict (409) shows the server message in the dialog', ...); // respond 409 envelope {'error': {'code': 'conflict', 'message': 'A project named Shop exists.', 'hint': ''}} → text visible, dialog still open
testWidgets('merge into another project replaces history with the target', (tester) async {
  final r = await pumpRouted(tester, initial: '/projects', routes: routes, overrides: [...]); // p1 (source), p2 'target'
  r.push('/projects/p1');
  await tester.pump();
  await tester.tap(find.byKey(const Key('project-merge')));
  await tester.pump();
  await tester.tap(find.text('target'));
  await tester.tap(find.byKey(const Key('merge-confirm')));
  await tester.pump();
  await tester.pump();
  expect(log.single.url.path, '/api/projects/p2/merge');
  expect(jsonDecode(log.single.body), {'from': 'p1'});
  expect(locationOf(r), '/projects/p2');
  r.pop();
  await tester.pump();
  expect(locationOf(r), '/projects'); // the merged-away project is not in history
});
testWidgets('detail lists scans newest first in the vocabulary and opens results', ...);
testWidgets('merge failure keeps the dialog open with the escaped API message', ...);
// POST /merge → 409 {'error': {'code': 'conflict', 'message': 'Cannot merge\u202E', 'hint': ''}} → dialog shows 'Cannot merge\\u202E', location unchanged
testWidgets('a project that no longer exists links back to Projects', (tester) async {
  final r = await pumpRouted(tester, initial: '/projects/p9', routes: routes, overrides: [
    projectProvider.overrideWith((ref, id) async => throw const ApiException(404, 'not_found', 'Project not found.', ''))]);
  expect(find.text('This project no longer exists'), findsOneWidget);
  await tester.tap(find.byKey(const Key('project-gone')));
  await tester.pump(const Duration(milliseconds: 300));
  expect(locationOf(r), '/projects');
});
test('hasForbiddenControls covers exactly the contract set', () {
  for (final c in [0x00, 0x1F, 0x7F, 0x9F, 0x061C, 0x200B, 0x200F, 0x2028, 0x202E, 0x2060, 0x206F, 0xFEFF, 0xE0000, 0xE007F]) {
    expect(hasForbiddenControls('a${String.fromCharCode(c)}b'), isTrue, reason: c.toRadixString(16));
  }
  for (final c in [0x20, 0xA0, 0x061B, 0x200A, 0x2010, 0x2027, 0x202F, 0x2070, 0xFEFE, 0xE0080, 0x1F600]) {
    expect(hasForbiddenControls('a${String.fromCharCode(c)}b'), isFalse, reason: c.toRadixString(16));
  }
});
// scans: done issues (d1), done nothing-scanned (d2) → 'Nothing scanned' + reason; tap d1 → '/scans/d1/findings'
```

`api_client_test.dart`: `project('p1')` → `GET /api/projects/p1` parses `scans`; `renameProject` / `mergeProject` send `X-VibeScan: 1`, `Content-Type: application/json` and the bodies above; `project('..')` throws `ApiException(code: 'invalid_id')` without a request.

- [ ] **Step 2: Stubs, RED commit, CI loop** — commit `test(frontend): DF-09 projects tests (RED)`. Expected: Test FAIL in the listed files.

- [ ] **Step 3: Implement** per Interfaces.

- [ ] **Step 4: GREEN commit, CI loop** — commit `feat(frontend): DF-09 projects list, detail, rename and merge`. Expected: GREEN (every `frontend` step success).

### Task DF-10: New scan — project selector (prefilled from `?project=`), chips unchanged

**Files:**
- Modify: `frontend/lib/features/scan_new/new_scan_page.dart` (`NewScanPage({super.key, this.initialProjectId})`, `NewScanState.projectId`, `NewScanController.setProject`, `start()` passes it), `frontend/lib/core/api_client.dart` (`createScan(…, String? projectId)`), `frontend/lib/app.dart` (`/scan/new` builder reads `state.uri.queryParameters['project']`)
- Test: `frontend/test/features/new_scan_page_test.dart`, `frontend/test/core/api_client_test.dart`

**Interfaces:**
- Consumes: `projectsProvider`, `Project.title`, existing chips/mode toggle (unchanged), `ArchiveDropZone` (DF-08).
- Produces: `ApiClient.createScan({required String uploadId, required String mode, List<String> categories = const [], bool aiTriage = false, bool aiReview = false, String? projectId})` — adds `"project_id": projectId` to the body **only when non-null** (older backends never see the key); `NewScanState.projectId` (`String?`, `copyWith(projectId:)` with the `_keep` sentinel); `void NewScanController.setProject(String? id)`; project selector `DropdownMenu<String?>(key: Key('new-scan-project'))` labelled "Project" with first entry `'Automatic (by file name)'` (value null) then every project title; when `initialProjectId` is given it is applied once in `initState` via `setProject`; an id not in the list still submits (the backend answers 404 with its envelope, shown in the existing error card). Helper text under the selector: `'Scans of the same project share a history. Automatic groups by the zip’s name.'`

- [ ] **Step 1: Write the failing tests**

```dart
testWidgets('?project= preselects the project and the scan is created with it', (tester) async {
  // routes: GoRoute('/scan/new', builder: (_, s) => NewScanPage(initialProjectId: s.uri.queryParameters['project'])), stubRoute('/scans/:id', 'WAIT')
  // projectsProvider → [fakeProject(id: 'p1', name: 'flask-vibe'), fakeProject(id: 'p2', name: 'shop')]
  // recordingClient: /api/uploads → uploadJson, /api/scans → {'scan_id': 's1'}
  final r = await pumpRouted(tester, initial: '/scan/new?project=p2', routes: routes, overrides: overrides);
  expect(find.text('shop'), findsWidgets); // selector shows the preselected title
  controllerOf(tester).pick(PickedArchive(name: 'shop.zip', size: 10, read: () async => Uint8List(10)));
  await tester.pump();
  await tester.tap(find.byKey(const Key('new-scan-start')));
  await tester.pump();
  await tester.pump();
  final create = log.singleWhere((q) => q.url.path == '/api/scans');
  expect(jsonDecode(create.body), containsPair('project_id', 'p2'));
  expect(locationOf(r), '/scans/s1');
});
testWidgets('Automatic leaves project_id out of the body', ...); // initial '/scan/new' → body has no 'project_id' key
testWidgets('mode and category chips still work with a project chosen', ...); // targeted + 'injection' → categories ['injection'], project_id 'p1'
```

(`controllerOf(tester)` = `ProviderScope.containerOf(tester.element(find.byType(NewScanPage))).read(newScanControllerProvider.notifier)`.)

- [ ] **Step 2: Stubs, RED commit, CI loop** — commit `test(frontend): DF-10 project selector tests (RED)`. Expected: Test FAIL in `new_scan_page_test.dart`.

- [ ] **Step 3: Implement** per Interfaces.

- [ ] **Step 4: GREEN commit, CI loop** — commit `feat(frontend): DF-10 new scan joins a chosen project`. Expected: GREEN (every `frontend` step success).

### Task DF-11: Settings — Appearance (Theme, Glass, Display name) and restyled capability cards

**Files:**
- Modify: `frontend/lib/features/settings/settings_page.dart` (new `AppearanceSection` above Capabilities; `CapabilityCard` restyle)
- Test: `frontend/test/features/settings_page_test.dart` (append; existing keys/cases keep passing)

**Interfaces:**
- Consumes: `hasForbiddenControls` (DF-09), `AppSettings.theme/glass/displayName`, `ApiClient.patchSettings(Map<String, Object?>)`, `settingsProvider`, `reduceTransparencyProvider`, `themeModeValue`, `glassLevelValue`, `StatusTile`, `VsPanel`, `escapeControlChars`.
- Produces:
  - `String? validateDisplayName(String v)` — trimmed; `trimmed.runes.length > 40` → `'Use at most 40 characters.'`; `hasForbiddenControls(v)` (DF-09, the shared contract rule) → `'Names can’t contain control or direction characters.'`; empty is allowed (no name).
  - `class AppearanceSection extends ConsumerStatefulWidget { const AppearanceSection({super.key, required this.settings}); }` — group label `APPEARANCE`; **Theme** `SegmentedButton<String>(key: Key('settings-theme'))` System/Light/Dark (`system|light|dark`); **Glass** `SegmentedButton<String>(key: Key('settings-glass'))` Off/Floating only/Everywhere (`off|floating|everywhere`) with helper `'Frosted panels. Off is lightest on older laptops.'`, and when `reduceTransparencyProvider` is true `'Your system asks for less transparency, so glass stays off.'`; **Display name** `TextField(key: Key('settings-display-name'), maxLength: 40)` + **Save** `Key('settings-display-name-save')`, helper `'Shown in the greeting on Home. Leave blank for none.'`. Each change sends exactly one-key patches — `{'theme': v}`, `{'glass': v}`, `{'display_name': trimmed}` — then `ref.invalidate(settingsProvider)`; an `ApiException` shows its escaped `display` in a SnackBar and the control reverts.
  - `CapabilityCard`: `VsPanel` row with `StatusTile` — available → `ScanState.clean` + `'Ready · <version>'`; Bandit unavailable → `ScanState.failed` + `'Missing — scans cannot run'`; Semgrep/Ollama unavailable → `ScanState.nothingScanned` + `'Optional — not installed'`; the existing `capabilityHint` text below.

- [ ] **Step 1: Write the failing tests**

```dart
// helper pumpSettingsApp(WidgetTester t, {required Map<String, Object?> initial}): pumps
// ProviderScope(overrides: [apiClientProvider, healthProvider → fakeHealth()], child: VibeScanApp(router: GoRouter(initialLocation: '/settings',
// routes: [GoRoute('/settings', → SettingsPage)]))) with apiClientProvider → recordingClient(log, …): GET /api/settings → current
// (fakeSettings JSON merged with `initial`), PATCH → current = {...current, ...body}; returns current
testWidgets('choosing Dark persists theme=dark and the app turns dark', (tester) async {
  await pumpSettingsApp(tester, initial: {'theme': 'light', 'glass': 'floating', 'display_name': ''});
  expect(Theme.of(tester.element(find.byType(SettingsPage))).brightness, Brightness.light);
  await tester.tap(find.descendant(of: find.byKey(const Key('settings-theme')), matching: find.text('Dark')));
  await tester.pump();
  await tester.pump();
  final patch = log.singleWhere((r) => r.method == 'PATCH');
  expect(patch.headers['X-VibeScan'], '1');
  expect(jsonDecode(patch.body), {'theme': 'dark'});
  await tester.pump(const Duration(milliseconds: 300));
  expect(Theme.of(tester.element(find.byType(SettingsPage))).brightness, Brightness.dark);
});
testWidgets('Glass: Everywhere sends glass=everywhere', ...);          // body {'glass': 'everywhere'}
testWidgets('display name is trimmed and saved', ...);                 // '  Ali  ' → {'display_name': 'Ali'}
testWidgets('display name with a control character is refused before PATCH (Review Focus 3)', (tester) async {
  await pumpSettingsApp(tester, initial: {'display_name': ''});
  await tester.enterText(find.byKey(const Key('settings-display-name')), 'a\u0007b');
  await tester.tap(find.byKey(const Key('settings-display-name-save')));
  await tester.pump();
  expect(find.text('Names can’t contain control or direction characters.'), findsOneWidget);
  expect(log.where((r) => r.method == 'PATCH'), isEmpty);
});
test('validateDisplayName', () {
  expect(validateDisplayName('x' * 41), 'Use at most 40 characters.');
  expect(validateDisplayName('x' * 40), isNull);
  expect(validateDisplayName('😀' * 40), isNull);   // counts code points, not UTF-16 units
  expect(validateDisplayName('😀' * 41), 'Use at most 40 characters.');
  expect(validateDisplayName('Ali\u200B'), 'Names can’t contain control or direction characters.');
  expect(validateDisplayName(''), isNull);
  expect(validateDisplayName('Ali\u202E'), 'Names can’t contain control or direction characters.');
});
testWidgets('capability cards carry glyph + words, not colour alone', ...);
// fakeHealth(banditAvailable: false, semgrepAvailable: false): Bandit card has Icons.close_rounded and 'Missing — scans cannot run';
// Semgrep card has '!' and 'Optional — not installed'
testWidgets('reduce transparency explains why glass is off', ...);    // reduceTransparencyProvider → true: the note text is shown
```

- [ ] **Step 2: Stubs, RED commit, CI loop** — commit `test(frontend): DF-11 appearance settings tests (RED)`. Expected: Test FAIL in `settings_page_test.dart` (new cases only).

- [ ] **Step 3: Implement** per Interfaces.

- [ ] **Step 4: GREEN commit, CI loop** — commit `feat(frontend): DF-11 appearance settings and restyled capability cards`. Expected: GREEN (every `frontend` step success).

### Task DF-12: Glass — `GlassSurface`, gated by setting and reduce-transparency, applied per level

**Files:**
- Create: `frontend/lib/core/theme/glass.dart`
- Modify: `frontend/lib/core/theme/vs_panel.dart` (delegates to `GlassSurface`), `frontend/lib/features/shell/app_shell.dart` (sidebar background → `GlassSurface(placement: GlassPlacement.structural, borderRadius: BorderRadius.zero)`), `frontend/lib/features/projects/project_dialogs.dart` (use `showVsDialog`), `frontend/lib/features/results/finding_row.dart` (link-confirm dialog via `showVsDialog`)
- Test: `frontend/test/core/glass_test.dart`

**Interfaces:**
- Consumes: `GlassLevel`, `appearanceProvider`, `reduceTransparencyProvider`, `VsColors.glassFill/glassHairline/surface/separator`, `VsShapes.lightShadow`.
- Produces:
  - `enum GlassPlacement { floating, structural }` (floating = toasts, percentage pill, Cancel, dialogs; structural = sidebar and grouped panels).
  - `bool glassEnabled(GlassLevel level, GlassPlacement p, {required bool reduceTransparency})` — false when `reduceTransparency` or `level == off`; `floating` level → only `GlassPlacement.floating`; `everywhere` → both.
  - `const double kGlassBlurSigma = 18`; `const double kGlassSaturation = 1.8` (plan-chosen); `List<double> saturationMatrix(double s)` — with `lr = 0.2126, lg = 0.7152, lb = 0.0722`: rows `[lr(1−s)+s, lg(1−s), lb(1−s), 0, 0]`, `[lr(1−s), lg(1−s)+s, lb(1−s), 0, 0]`, `[lr(1−s), lg(1−s), lb(1−s)+s, 0, 0]`, `[0, 0, 0, 1, 0]`.
  - `class GlassSurface extends ConsumerWidget { const GlassSurface({super.key, required this.child, this.placement = GlassPlacement.floating, this.borderRadius = const BorderRadius.all(Radius.circular(14)), this.padding = EdgeInsets.zero}); }` — enabled: `ClipRRect` → `BackdropFilter(filter: ImageFilter.compose(outer: ColorFilter.matrix(saturationMatrix(kGlassSaturation)), inner: ImageFilter.blur(sigmaX: 18, sigmaY: 18)))` → `DecoratedBox(color: glassFill, border: Border.all(color: glassHairline, width: 1))`, wrapped in a `RepaintBoundary`; disabled: `DecoratedBox(color: surface, border: Border.all(color: separator, width: 1), boxShadow: light ? lightShadow : null)`. Both keep `borderRadius`.
  - `VsPanel(floating: f)` → `GlassSurface(placement: f ? GlassPlacement.floating : GlassPlacement.structural)`.
  - `Future<T?> showVsDialog<T>(BuildContext context, {required WidgetBuilder builder})` — `showDialog` with `Dialog(backgroundColor: Colors.transparent, elevation: 0, child: GlassSurface(child: builder(c)))`.

- [ ] **Step 1: Write the failing tests**

```dart
test('glass truth table', () {
  for (final p in GlassPlacement.values) {
    expect(glassEnabled(GlassLevel.off, p, reduceTransparency: false), isFalse);
    expect(glassEnabled(GlassLevel.everywhere, p, reduceTransparency: false), isTrue);
    expect(glassEnabled(GlassLevel.everywhere, p, reduceTransparency: true), isFalse);
  }
  expect(glassEnabled(GlassLevel.floating, GlassPlacement.floating, reduceTransparency: false), isTrue);
  expect(glassEnabled(GlassLevel.floating, GlassPlacement.structural, reduceTransparency: false), isFalse);
});
test('saturation matrix', () {
  expect(saturationMatrix(1), [1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0]);
  final grey = saturationMatrix(0);
  expect(grey.sublist(0, 3), [0.2126, 0.7152, 0.0722]);
  expect(saturationMatrix(1.8)[0], closeTo(1.62992, 1e-9));
});

Color fillOf(WidgetTester t, Finder f) => ((t.widget<DecoratedBox>(find.descendant(of: f, matching: find.byType(DecoratedBox)).first)
    .decoration) as BoxDecoration).color!;

for (final (level, reduce, floatingGlass, panelGlass) in [
  (GlassLevel.off, false, false, false), (GlassLevel.floating, false, true, false),
  (GlassLevel.everywhere, false, true, true), (GlassLevel.everywhere, true, false, false)]) {
  testWidgets('$level (reduce transparency: $reduce): toast glass=$floatingGlass, panel glass=$panelGlass', (tester) async {
    await pumpHost(tester, Column(children: const [
      VsPanel(key: Key('toast'), floating: true, child: Text('t')), VsPanel(key: Key('panel'), child: Text('p'))]),
      overrides: [appearanceProvider.overrideWithValue(Appearance(glass: level)), reduceTransparencyProvider.overrideWithValue(reduce)]);
    expect(fillOf(tester, find.byKey(const Key('toast'))), floatingGlass ? VsColors.light.glassFill : VsColors.light.surface);
    expect(fillOf(tester, find.byKey(const Key('panel'))), panelGlass ? VsColors.light.glassFill : VsColors.light.surface);
    expect(find.descendant(of: find.byKey(const Key('toast')), matching: find.byType(BackdropFilter)), floatingGlass ? findsOneWidget : findsNothing);
  });
}
testWidgets('dialogs float on glass at the default level', ...); // showVsDialog → the dialog's fill is glassFill with Appearance() defaults
```

- [ ] **Step 2: Stubs, RED commit, CI loop** — `glassEnabled` returns false, `saturationMatrix` returns identity. Commit `test(frontend): DF-12 glass gating tests (RED)`. Expected: Test FAIL in `glass_test.dart`.

- [ ] **Step 3: Implement** per Interfaces.

- [ ] **Step 4: GREEN commit, CI loop** — commit `feat(frontend): DF-12 frosted glass surfaces gated by setting and reduce-transparency`. Expected: GREEN (every `frontend` step success).

### Task DF-13: Pattern explainer page (`/patterns/<family>`), Fix-box fallback and row link

**Files:**
- Create: `frontend/lib/core/explainers.dart`, `frontend/lib/features/patterns/pattern_page.dart`
- Modify: `frontend/lib/app.dart` (route `/patterns/:family` → `PatternPage(family:, findingId: int.tryParse(query['finding'] ?? ''))`), `frontend/lib/features/results/finding_row.dart` (Fix fallback, "About this pattern" link)
- Test: `frontend/test/core/explainers_test.dart`, `frontend/test/features/pattern_page_test.dart`, `frontend/test/features/results/finding_row_test.dart` (append)

**Interfaces:**
- Consumes: `kRuleFamilies`, `familyFor`, `findingProvider`, `splitRemediation`, `safeExternalUri`, `escapeControlChars`, `VsPanel`, `AppBackButton`.
- Produces:
  - `@immutable class PatternExplainer { const PatternExplainer({required this.what, required this.spot, required this.avoid}); final String what, spot, avoid; }`; `const Map<String, PatternExplainer> kExplainers` with one entry for **every** `kRuleFamilies` id (the 20 Bandit families from DF-05a). Copy rules (the implementer writes it): each field 1–2 plain sentences, ≤ 240 characters, second person, no CWE/OWASP ids or tool names except where the user must type them (e.g. `shell=True`), `avoid` is a concrete change. `sql_injection` is exact: what `"Your code builds a database query by gluing text together, so a visitor can slip their own SQL into it."`, spot `"Look for f-strings, + or % inside execute(), raw() or extra() calls."`, avoid `"Pass values as query parameters (cursor.execute(sql, params)) or use the ORM's filters instead of building the string."`.
  - `class PatternPage extends ConsumerWidget { const PatternPage({super.key, required this.family, this.findingId}); }` — known family: `AppBar` title = family title; three `VsPanel` sections headed "What it is", "How to spot it", "How to avoid it". Unknown family (incl. `rule:<id>`): title = escaped id after `rule:` (or the escaped family string); with `findingId` → "What the scanner says" panel with `splitRemediation(finding.remediation)` why + fix and an "Open scanner documentation" link (http/https only, existing confirm dialog); without → `'No write-up for this pattern yet.'` + `'Open a finding of this kind to see the scanner’s advice.'`. Back = `AppBackButton(fallback: '/')`.
  - `FindingRow` additions: Fix box text = `parts.fix` if non-empty, else `kExplainers[familyFor(ruleId)?.id]?.avoid`, else no Fix box (decision 4); link `TextButton(key: Key('row-pattern-link'), 'About this pattern')` → `context.push('/patterns/${familyFor(ruleId)?.id ?? 'rule:${ruleId}'}?finding=${id}')` (path segment URI-encoded).

- [ ] **Step 1: Write the failing tests**

```dart
// explainers_test.dart
test('every family has an explainer within the copy rules', () {
  expect(kExplainers.keys.toSet(), kRuleFamilies.keys.toSet());
  for (final MapEntry(:key, :value) in kExplainers.entries) {
    for (final text in [value.what, value.spot, value.avoid]) {
      expect(text.trim(), isNotEmpty, reason: key);
      expect(text.length, lessThanOrEqualTo(240), reason: key);
      expect(text, isNot(matches(RegExp(r'CWE-|OWASP|A0\d:'))), reason: key);
    }
  }
  expect(kExplainers['sql_injection']!.what,
      'Your code builds a database query by gluing text together, so a visitor can slip their own SQL into it.');
});

// pattern_page_test.dart (routes: stubRoute('/', 'HOME'), GoRoute('/patterns/:family', → PatternPage))
testWidgets('known family shows what / spot / avoid', (tester) async {
  await pumpRouted(tester, initial: '/patterns/sql_injection', routes: routes);
  expect(find.text('SQL built from strings'), findsOneWidget);
  for (final h in ['What it is', 'How to spot it', 'How to avoid it']) expect(find.text(h), findsOneWidget);
  expect(find.text(kExplainers['sql_injection']!.avoid), findsOneWidget);
});
testWidgets('unknown family opened from a finding shows its remediation', (tester) async {
  await pumpRouted(tester, initial: '/patterns/rule:Z1?finding=7', routes: routes,
      overrides: [findingProvider.overrideWith((ref, id) async => fakeFinding(id: id, ruleId: 'Z1'))]);
  expect(find.text('Z1'), findsWidgets);
  expect(find.text('What the scanner says'), findsOneWidget);
  expect(find.text('Use query parameters instead of f-strings.'), findsOneWidget);
});
testWidgets('unknown family from Home has no write-up yet', ...); // '/patterns/rule:Z1' → 'No write-up for this pattern yet.'
testWidgets('hostile family path is escaped', ...);              // '/patterns/rule:%E2%80%AEx' → title 'x' preceded by '\\u202E'
testWidgets('Back from a deep-linked explainer goes home', ...);  // tap Key('app-back') → '/'

// finding_row_test.dart (append)
testWidgets('Bandit finding without a fix paragraph gets the family advice in the Fix box', ...);
// fakeFinding(ruleId: 'B608') expanded → 'FIX' label and kExplainers['sql_injection']!.avoid visible
testWidgets('unknown rule without a fix paragraph has no Fix box', ...); // ruleId 'Z9' → find.text('FIX') findsNothing
testWidgets('About this pattern opens the explainer for this finding', ...);
// tap Key('row-pattern-link') → location '/patterns/sql_injection?finding=7'
```

- [ ] **Step 2: Stubs, RED commit, CI loop** — empty `kExplainers`, `PatternPage` renders nothing. Commit `test(frontend): DF-13 pattern explainer tests (RED)`. Expected: Test FAIL in the three files.

- [ ] **Step 3: Implement** per Interfaces (write the 19 remaining explainers to the copy rules).

- [ ] **Step 4: GREEN commit, CI loop** — commit `feat(frontend): DF-13 pattern explainers and fix-box fallback`. Expected: GREEN (every `frontend` step success).

### Task DF-14: Remove dead code, full suite, rebuild the committed bundle from CI, re-stamp

**Files:**
- Delete: `frontend/lib/features/findings/{findings_page,finding_tile,severity_badge}.dart`, `frontend/test/features/{findings_page_test,finding_tile_test,severity_badge_test}.dart`, `frontend/assets/lottie/**`, `frontend/test/assets/lottie_test.dart`
- Modify: `frontend/lib/core/theme.dart` (drop `SeverityColors`, `kSeedColor`), `frontend/pubspec.yaml` (remove only the `assets: - assets/lottie/` entry; **dependencies untouched**), any remaining import of the deleted files
- Create: `frontend/test/dead_code_test.dart`
- Replace: `backend/static/web/**` (from the CI `web-build` artifact), `backend/static/web/.build-stamp`, (`frontend/web/favicon.png` and `frontend/web/icons/*.png` are only re-copied if they differ from the final artifact, decision 8)

**Interfaces:**
- Consumes: everything above. Produces: the shipped bundle.

- [ ] **Step 1: Write the dead-code test**

```dart
test('the old findings feature, Lottie assets and SeverityColors are gone', () {
  expect(Directory('lib/features/findings').existsSync(), isFalse);
  expect(Directory('assets/lottie').existsSync(), isFalse);
  final pubspec = File('pubspec.yaml').readAsStringSync();
  expect(pubspec, isNot(contains('assets/lottie/')));
  for (final f in Directory('lib').listSync(recursive: true).whereType<File>()) {
    final src = f.readAsStringSync();
    for (final banned in ['SeverityColors', 'package:lottie', 'features/findings/', 'Icons.radar', 'kSeedColor']) {
      expect(src.contains(banned), isFalse, reason: '${f.path} still references $banned');
    }
  }
});
```

- [ ] **Step 2: Delete the dead code, RED/GREEN in one loop** — the test fails until the deletions land; commit the test and deletions together as `chore(frontend): DF-14 remove the old findings feature, Lottie assets and SeverityColors` and run the CI loop. Expected: Check formatting, Analyze, Test = success with **every** test file passing (`flutter test --reporter expanded` ends `All tests passed!`) and the build and `web-build` upload succeed.

- [ ] **Step 3: Record the bundle's current outbound hosts** (before anything under `backend/static/web` changes)

```bash
S="<your session scratchpad>/df14"; mkdir -p "$S/before"   # downloads go to their own empty dir
grep -aoE 'https?://[A-Za-z0-9.-]+' "$REPO/backend/static/web/main.dart.js" | sort -u > "$S/before/hosts.txt"
```

- [ ] **Step 4: Replace the bundle byte for byte from Step 2's green push run**

```bash
rm -rf "$S/web" && mkdir -p "$S/web"
gh run download <step-2 run id> --repo muhammadumer-waheed/vibescan -n web-build -D "$S/web"
rsync -a --delete --exclude .build-stamp "$S/web/" "$REPO/backend/static/web/"
diff -r "$S/web" "$REPO/backend/static/web" -x .build-stamp -x .last_build_id && echo BUNDLE-OK
cmp "$S/web/favicon.png" "$REPO/frontend/web/favicon.png" && for f in "$S/web/icons/"*.png; do cmp "$f" "$REPO/frontend/web/icons/$(basename "$f")"; done && echo ICONS-OK
grep -aoE 'https?://[A-Za-z0-9.-]+' "$REPO/backend/static/web/main.dart.js" | sort -u > "$S/after-hosts.txt"
comm -13 "$S/before/hosts.txt" "$S/after-hosts.txt"                        # must print nothing (no new hosts)
test -f "$REPO/backend/static/web/favicon.svg" && grep -c 'M14 22 A24 24 0 0 0 50 22' "$REPO/backend/static/web/index.html"
```

Expected: `BUNDLE-OK`, `ICONS-OK`, empty `comm` output, `1`. If `comm` prints a host, stop and report it (do not commit). If `ICONS-OK` is missing, copy the artifact's `favicon.png`/`icons/*.png` into `frontend/web` as well and note that rendering drifted since DF-02.

- [ ] **Step 5: Re-stamp (the lane's last stamp write) and commit**

```bash
python3 -I "$REPO/scripts/check_build_stamp.py" --repo "$REPO" --write     # prints "wrote backend/static/web/.build-stamp = <sha>"
python3 -I "$REPO/scripts/check_build_stamp.py" --repo "$REPO"             # "OK: build stamp matches (...)"
git -C "$REPO" add backend/static/web frontend/web/favicon.png frontend/web/icons
git -C "$REPO" commit -m "build(frontend): DF-14 rebuild the committed web bundle from CI"
```

No `frontend/lib/**` or `pubspec.lock` change may follow this commit; if one does, repeat Steps 2–5.

- [ ] **Step 6: Confirm the gate**

Run the CI loop on the push. Expected: GREEN. The stamp and bundle-diff steps do not run on push: they run on the PR from `feat/design-pass-frontend` to `design/hig-pass` (the controller opens it) and on `main`. When the PR exists, check its run: `gh run list --repo muhammadumer-waheed/vibescan --workflow ci.yml --branch feat/design-pass-frontend --event pull_request --limit 1 --json databaseId,headSha,conclusion`, then the step listing above. Expected: `Check the build stamp` and `Committed bundle equals the build` both `success`. If the diff fails only on `favicon.png`/`icons/*`, the renderer is not deterministic: report the differing files and both run ids instead of looping.

- [ ] **Step 7: Manual acceptance (spec §11), once the backend lane's endpoints are merged**

Start the app (`./run.sh` or `run.cmd`) and check on `flask-vibe.zip` and a notebook-only zip, in Light and Dark and with Glass Off / Floating only / Everywhere: verdict + tiles + footer; amber "Nothing scanned" with its reason on Home, results and step log; Back from results → Dashboard; logo → Home; `/scans/<id>/findings/<fid>` deep link; waiting screen trail + 600 ms hold + replace; Projects rename/merge; Settings persistence across reload. Record anything that differs as a follow-up note; it does not block the CI gate.

