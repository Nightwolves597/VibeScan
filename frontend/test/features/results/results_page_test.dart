import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/appearance.dart';
import 'package:vibescan_frontend/core/format.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/theme/vs_colors.dart';
import 'package:vibescan_frontend/features/results/results_page.dart';
import 'package:vibescan_frontend/features/results/segments.dart';

import '../../support/fakes.dart';
import '../../support/harness.dart';

final List<FindingsKey> keys = <FindingsKey>[];
final List<http.Request> log = <http.Request>[];
int countsCalls = 0;
int projectsCalls = 0;
int statsCalls = 0;

const SegmentCounts _defaultCounts = SegmentCounts(
  all: 3,
  fixSoon: 2,
  worthALook: 1,
  done: 0,
);

Map<String, String> _coverage12() {
  return <String, String>{
    for (var i = 0; i < kCategoryIds.length; i++)
      kCategoryIds[i]: i < 8 ? 'ran' : 'skipped',
  };
}

ScanSummary _defaultScan() {
  return fakeScan(
    status: 'done',
    phase: 'done',
    progress: 100,
    coverage: _coverage12(),
    summary: fakeSummary(
      total: 3,
      filesScanned: 23,
      byStatus: const {'open': 3},
      bySeverity: const {'high': 2, 'low': 1},
      coverageReasons: const {
        'rate_limit': 'no_detector',
        'mfa': 'no_detector',
        'api_auth': 'no_detector',
        'email_auth': 'not_applicable',
      },
    ),
  );
}

ScanSummary _doneScan(RiskSummary summary, Map<String, String> coverage) {
  return fakeScan(
    status: 'done',
    phase: 'done',
    progress: 100,
    coverage: coverage,
    summary: summary,
  );
}

FindingsPage _defaultPage(FindingsKey key) {
  return FindingsPage(
    total: 3,
    items: [
      fakeFinding(),
      fakeFinding(id: 8, ruleId: 'B113'),
      fakeFinding(id: 9, severity: 'low', ruleId: 'B311'),
    ],
  );
}

Object? _patched(http.Request request) {
  final body = jsonDecode(request.body) as Map<String, Object?>;
  return findingJson(status: body['status']! as String);
}

Future<GoRouter> pumpResults(
  WidgetTester t, {
  ScanSummary? scan,
  String initial = '/scans/abc/findings',
  FindingsPage Function(FindingsKey key)? page,
  Map<int, Finding> byId = const {},
  SegmentCounts counts = _defaultCounts,
  ApiClient? api,
  double width = 1200,
}) {
  final shown = scan ?? _defaultScan();
  final pageOf = page ?? _defaultPage;
  final client = api ?? apiWith(recordingClient(log, _patched));
  return pumpRouted(
    t,
    initial: initial,
    width: width,
    routes: [
      stubRoute('/', 'HOME'),
      GoRoute(
        path: '/scans/:id/findings',
        builder: (_, s) => ResultsPage(scanId: s.pathParameters['id']!),
      ),
      GoRoute(
        path: '/scans/:id/findings/:fid',
        builder: (_, s) {
          final fid = int.parse(s.pathParameters['fid']!);
          return ResultsPage(
            scanId: s.pathParameters['id']!,
            linkedFindingId: fid,
          );
        },
      ),
      stubRoute('/scans/:id', 'LOG'),
      GoRoute(
        path: '/scan/new',
        builder: (_, s) {
          final project = s.uri.queryParameters['project'] ?? '-';
          return Scaffold(body: Text('NEW $project'));
        },
      ),
    ],
    overrides: [
      // Glass surfaces read the appearance; keep /api/settings out of `log`.
      appearanceProvider.overrideWithValue(const Appearance()),
      // Re-run AI reads health; keep /api/health out of `log`.
      healthProvider.overrideWith((ref) async => fakeHealth()),
      scanProvider.overrideWith((ref, id) => Stream.value(shown)),
      segmentCountsProvider.overrideWith((ref, id) async {
        countsCalls++;
        return counts;
      }),
      findingsProvider.overrideWith((ref, key) async {
        keys.add(key);
        return pageOf(key);
      }),
      findingProvider.overrideWith((ref, id) async => byId[id]!),
      projectsProvider.overrideWith((ref) async {
        projectsCalls++;
        return <Project>[];
      }),
      statsOverviewProvider.overrideWith((ref) async {
        statsCalls++;
        return const StatsOverview();
      }),
      apiClientProvider.overrideWithValue(client),
    ],
  );
}

/// Scrolls [finder] into view, then taps it.
Future<void> tapVisible(WidgetTester t, Finder finder) async {
  await t.ensureVisible(finder);
  await t.pump();
  await t.tap(finder);
}

Future<void> expand(WidgetTester t, String title) async {
  await tapVisible(t, find.text(title));
  await t.pump(const Duration(milliseconds: 300));
}

const String _sqlTitle = 'Database query built from text (SQL injection)';

void main() {
  setUp(() {
    keys.clear();
    log.clear();
    countsCalls = 0;
    projectsCalls = 0;
    statsCalls = 0;
  });

  testWidgets('verdict, meta, tiles and footer', (tester) async {
    final handle = tester.ensureSemantics();
    await pumpResults(tester);
    expect(find.text('2 things to fix before you share this'), findsOneWidget);
    expect(
      find.textContaining('23 files scanned · 8 of 12 checks ran'),
      findsOneWidget,
    );
    expect(find.bySemanticsLabel('Grade B, risk 12'), findsOneWidget);
    expect(find.bySemanticsLabel('0 critical'), findsOneWidget);
    expect(find.bySemanticsLabel('2 high'), findsOneWidget);
    final zero = tester.widget<Text>(
      find.descendant(
        of: find.bySemanticsLabel('0 critical'),
        matching: find.text('0'),
      ),
    );
    expect(zero.style!.color, VsColors.light.tertiaryText);
    expect(
      find.text(
        '3 checks skipped (no detector yet) · '
        '1 check skipped (not applicable to uploads)',
      ),
      findsOneWidget,
    );
    expect(find.text('Fix soon · 2'), findsOneWidget);
    expect(find.text('Worth a look · 1'), findsOneWidget);
    expect(find.text('Done · 0'), findsOneWidget);
    handle.dispose();
  });

  testWidgets('segments query multi-value filters', (tester) async {
    await pumpResults(tester);
    await tester.tap(find.text('Fix soon · 2'));
    await tester.pump();
    expect(keys.last.filters.severity, 'critical,high,medium');
    expect(keys.last.filters.status, 'open,confirmed');
    await tester.tap(find.text('Done · 0'));
    await tester.pump();
    expect(
      keys.last.filters.status,
      'fixed,false_positive,accepted_risk,dismissed',
    );
  });

  testWidgets('one expanded row per group; details folded', (tester) async {
    await pumpResults(tester);
    await expand(tester, _sqlTitle);
    const why = 'Use query parameters instead of f-strings.';
    expect(find.text(why), findsOneWidget);
    expect(find.text('B608'), findsNothing);
    await tapVisible(tester, find.text('Scanner details'));
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.textContaining('B608'), findsWidgets);
    await expand(tester, 'Web request without a timeout');
    expect(find.text(why), findsOneWidget);
    expect(find.byKey(const Key('triage-fixed')), findsOneWidget);
  });

  testWidgets('Mark as fixed PATCHes and refreshes counts', (tester) async {
    await pumpResults(tester);
    await expand(tester, _sqlTitle);
    final before = countsCalls;
    await tapVisible(tester, find.byKey(const Key('triage-fixed')));
    await tester.pump();
    expect(log.single.method, 'PATCH');
    expect(log.single.url.path, '/api/findings/7');
    expect(jsonDecode(log.single.body), {'status': 'fixed'});
    expect(log.single.headers['X-VibeScan'], '1');
    await tester.pump();
    expect(countsCalls, greaterThan(before));
  });

  testWidgets('a triage PATCH refreshes the projects list and Home stats', (
    tester,
  ) async {
    await pumpResults(tester);
    final container = ProviderScope.containerOf(
      tester.element(find.byType(ResultsPage)),
    );
    container.listen(projectsProvider, (_, _) {});
    container.listen(statsOverviewProvider, (_, _) {});
    await container.read(projectsProvider.future);
    await container.read(statsOverviewProvider.future);
    expect((projectsCalls, statsCalls), (1, 1));
    await expand(tester, _sqlTitle);
    await tapVisible(tester, find.byKey(const Key('triage-fixed')));
    await tester.pump();
    await tester.pump();
    await container.read(projectsProvider.future);
    await container.read(statsOverviewProvider.future);
    expect((projectsCalls, statsCalls), (2, 2));
  });

  testWidgets('a failed PATCH leaves the projects list alone', (tester) async {
    final mock = MockClient((request) async => http.Response('{}', 500));
    await pumpResults(tester, api: apiWith(mock));
    final container = ProviderScope.containerOf(
      tester.element(find.byType(ResultsPage)),
    );
    container.listen(projectsProvider, (_, _) {});
    await container.read(projectsProvider.future);
    await expand(tester, _sqlTitle);
    await tapVisible(tester, find.byKey(const Key('triage-fixed')));
    await tester.pump();
    await tester.pump();
    expect(projectsCalls, 1);
  });

  testWidgets('Not an issue sends false_positive', (tester) async {
    await pumpResults(tester);
    await expand(tester, _sqlTitle);
    await tapVisible(tester, find.byKey(const Key('triage-false-positive')));
    await tester.pump();
    expect(jsonDecode(log.single.body), {'status': 'false_positive'});
  });

  testWidgets('a fixed row offers Reopen', (tester) async {
    FindingsPage page(FindingsKey key) {
      final fixed = fakeFinding(status: 'fixed');
      return FindingsPage(total: 1, items: [fixed]);
    }

    await pumpResults(tester, page: page);
    expect(find.text('Fixed'), findsOneWidget);
    await expand(tester, _sqlTitle);
    expect(find.byKey(const Key('triage-fixed')), findsNothing);
    await tapVisible(tester, find.byKey(const Key('triage-reopen')));
    await tester.pump();
    expect(jsonDecode(log.single.body), {'status': 'open'});
  });

  testWidgets('a failed PATCH shows the escaped error', (tester) async {
    final mock = MockClient((request) async {
      final error = {
        'code': 'bad_status',
        'message': 'Nope\u202E.',
        'hint': 'Try again.',
      };
      return http.Response.bytes(
        utf8.encode(jsonEncode({'error': error})),
        422,
        headers: {'content-type': 'application/json; charset=utf-8'},
      );
    });
    await pumpResults(tester, api: apiWith(mock));
    await expand(tester, _sqlTitle);
    await tapVisible(tester, find.byKey(const Key('triage-fixed')));
    await tester.pump();
    await tester.pump();
    expect(find.text(r'Nope\u202E. Try again.'), findsOneWidget);
  });

  testWidgets('Back returns to where the user came from', (tester) async {
    final router = await pumpResults(tester, initial: '/');
    unawaited(router.push('/scans/abc/findings'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.byKey(const Key('app-back')), findsOneWidget);
    await tester.tap(find.byKey(const Key('app-back')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(locationOf(router), '/');
  });

  testWidgets('Back from a deep link goes home', (tester) async {
    final router = await pumpResults(tester);
    await tester.tap(find.byKey(const Key('app-back')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(locationOf(router), '/');
    expect(find.text('HOME'), findsOneWidget);
  });

  testWidgets('Rescan opens New scan with the project', (tester) async {
    await pumpResults(tester);
    await tester.tap(find.byKey(const Key('results-rescan')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.text('NEW p1'), findsOneWidget);
  });

  testWidgets('Export is disabled with a tooltip', (tester) async {
    final router = await pumpResults(tester);
    expect(find.byTooltip('Exports arrive in a later update'), findsOneWidget);
    await tester.tap(find.text('Export'));
    await tester.pump();
    expect(log, isEmpty);
    expect(locationOf(router), '/scans/abc/findings');
  });

  testWidgets('step log icon pushes the log; Back returns', (tester) async {
    final router = await pumpResults(tester);
    await tester.tap(find.byTooltip('Step log'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.text('LOG'), findsOneWidget);
    router.pop();
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.text('2 things to fix before you share this'), findsOneWidget);
    expect(router.canPop(), isFalse);
  });

  testWidgets('deep link to a loaded finding expands it', (tester) async {
    await pumpResults(tester, initial: '/scans/abc/findings/9');
    await tester.pump(const Duration(milliseconds: 100));
    const why = 'Use query parameters instead of f-strings.';
    expect(find.text(why), findsOneWidget);
    final title = find.text('Guessable random numbers');
    expect(tester.getRect(title).top, inInclusiveRange(0, 900));
    expect(find.text('LINKED FINDING'), findsNothing);
  });

  // Review Focus 2: page 1 holds ids 1-50, finding 55 is on page 2.
  testWidgets('unloaded deep link is pinned, never doubled', (tester) async {
    FindingsPage page(FindingsKey key) {
      final first = key.filters.offset == 0;
      final ids = first ? _ids(1, 50) : _ids(51, 60);
      return FindingsPage(
        total: 60,
        items: [
          for (final id in ids)
            fakeFinding(
              id: id,
              ruleId: 'Z1',
              title: id == 55 ? 'Unique 55' : 'Item $id',
            ),
        ],
      );
    }

    final linked = fakeFinding(id: 55, ruleId: 'Z1', title: 'Unique 55');
    await pumpResults(
      tester,
      initial: '/scans/abc/findings/55',
      page: page,
      byId: {55: linked},
    );
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('LINKED FINDING'), findsOneWidget);
    expect(find.text('Unique 55'), findsOneWidget);
    await tapVisible(tester, find.byKey(const Key('results-load-more')));
    await tester.pump();
    await tester.pump();
    expect(find.text('Item 60'), findsOneWidget);
    expect(find.text('Unique 55'), findsOneWidget);
    expect(find.byKey(const Key('results-load-more')), findsNothing);
  });

  testWidgets('a missing linked finding says so', (tester) async {
    FindingsPage page(FindingsKey key) {
      return FindingsPage(total: 1, items: [fakeFinding(id: 1, ruleId: 'Z1')]);
    }

    await pumpResults(tester, initial: '/scans/abc/findings/55', page: page);
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('LINKED FINDING'), findsOneWidget);
    expect(find.text('That finding could not be loaded.'), findsOneWidget);
  });

  testWidgets('finding of another scan links onwards', (tester) async {
    final other = fakeFinding(id: 55, scanId: 'zzz', ruleId: 'Z1');
    final router = await pumpResults(
      tester,
      initial: '/scans/abc/findings/55',
      page: (key) => const FindingsPage(total: 0, items: []),
      byId: {55: other},
    );
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('That finding belongs to another scan.'), findsOneWidget);
    await tester.tap(find.text('Open its results'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(locationOf(router), '/scans/zzz/findings/55');
  });

  testWidgets('tap targets are 44 px and labelled', (tester) async {
    final handle = tester.ensureSemantics();
    await pumpResults(tester);
    await expand(tester, _sqlTitle);
    await expectLater(tester, meetsGuideline(iOSTapTargetGuideline));
    await expectLater(tester, meetsGuideline(labeledTapTargetGuideline));
    handle.dispose();
  });

  testWidgets('search and category change the query', (tester) async {
    await pumpResults(tester);
    await tester.enterText(find.byKey(const Key('results-search')), 'sql');
    await tester.pump(const Duration(milliseconds: 299));
    expect(keys.last.filters.q, '');
    await tester.pump(const Duration(milliseconds: 2));
    expect(keys.last.filters.q, 'sql');
    await tester.tap(find.byKey(const Key('results-category')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    await tester.tap(find.text('Injection / SQLi'));
    await tester.pump();
    await tester.pump();
    expect(keys.last.filters.category, 'injection');
    expect(keys.last.filters.q, 'sql');
  });

  testWidgets('nothing-scanned scan: amber verdict', (tester) async {
    final summary = fakeSummary(
      grade: null,
      incomplete: true,
      total: 0,
      bySeverity: const {},
      coverageReasons: const {'injection': 'no_python_files'},
    );
    final scan = _doneScan(summary, const {'injection': 'skipped'});
    await pumpResults(tester, scan: scan);
    expect(
      find.text('Nothing was scanned: no Python files found'),
      findsOneWidget,
    );
    expect(find.text('!'), findsOneWidget);
    expect(find.textContaining('Fix soon'), findsNothing);
    expect(
      find.text('Nothing was checked, so there is nothing to list.'),
      findsOneWidget,
    );
    expect(find.byKey(const Key('results-footer')), findsOneWidget);
  });

  testWidgets('done scan with languages shows the language footer', (
    tester,
  ) async {
    final scan = _doneScan(
      fakeSummary(
        total: 3,
        byStatus: const {'open': 3},
        coverageReasons: const {'mfa': 'no_detector'},
        languages: const {
          'javascript': LanguageCoverage(
            files: 34,
            skipped: 1,
            scanned: 30,
            status: 'partial',
            reason: 'no_output',
          ),
        },
      ),
      _coverage12(),
    );
    await pumpResults(tester, scan: scan);
    expect(find.byKey(const Key('results-footer')), findsOneWidget);
    final text = tester.widget<Text>(
      find.byKey(const Key('results-language-footer')),
    );
    expect(text.data, 'Scanned: JavaScript 30/34');
  });

  testWidgets('a scan without languages has no language footer', (
    tester,
  ) async {
    await pumpResults(tester);
    expect(find.byKey(const Key('results-footer')), findsOneWidget);
    expect(find.byKey(const Key('results-language-footer')), findsNothing);
  });

  testWidgets('failed scan: escaped error and hint', (tester) async {
    final scan = fakeScan(status: 'failed', error: 'archive_too_large\u202E');
    await pumpResults(tester, scan: scan);
    expect(find.text(r'Scan failed: archive_too_large\u202E'), findsOneWidget);
    expect(find.textContaining('The archive was rejected.'), findsOneWidget);
    expect(find.textContaining('Fix soon'), findsNothing);
    expect(find.byKey(const Key('results-footer')), findsNothing);
  });

  testWidgets('cancelled scan shows only the verdict', (tester) async {
    await pumpResults(tester, scan: fakeScan(status: 'cancelled'));
    expect(find.text('This scan was cancelled'), findsOneWidget);
    expect(find.textContaining('You cancelled this scan.'), findsOneWidget);
    expect(find.textContaining('Fix soon'), findsNothing);
  });

  // Review Focus 5: a scan from before the design pass.
  testWidgets('legacy scan renders; Rescan has no project', (tester) async {
    final scan = fakeScan(
      status: 'done',
      phase: 'done',
      progress: 100,
      projectId: null,
      projectName: null,
      coverage: const {'injection': 'ran', 'mfa': 'skipped'},
      summary: fakeSummary(),
    );
    await pumpResults(tester, scan: scan);
    expect(find.text('Coverage: 1 ran, 1 skipped'), findsOneWidget);
    expect(find.textContaining('files scanned'), findsNothing);
    await tester.tap(find.byKey(const Key('results-rescan')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.text('NEW -'), findsOneWidget);
  });

  testWidgets('all-handled scan reads as clean', (tester) async {
    final summary = fakeSummary(
      total: 3,
      bySeverity: const {'high': 2, 'low': 1},
      byStatus: const {'fixed': 2, 'false_positive': 1},
    );
    FindingsPage page(FindingsKey key) {
      return FindingsPage(
        total: 3,
        items: [
          fakeFinding(status: 'fixed'),
          fakeFinding(id: 8, status: 'fixed', ruleId: 'B113'),
          fakeFinding(id: 9, status: 'false_positive', ruleId: 'B311'),
        ],
      );
    }

    const counts = SegmentCounts(all: 3, fixSoon: 0, worthALook: 0, done: 3);
    await pumpResults(
      tester,
      scan: _doneScan(summary, _coverage12()),
      page: page,
      counts: counts,
    );
    expect(find.text('Everything here has been handled'), findsOneWidget);
    expect(find.text('Done · 3'), findsOneWidget);
    expect(find.text('DONE'), findsOneWidget);
    expect(find.text('FIX SOON'), findsNothing);
    expect(find.text(_sqlTitle), findsOneWidget);
    expect(find.text('Web request without a timeout'), findsOneWidget);
    expect(find.text('Guessable random numbers'), findsOneWidget);
  });

  testWidgets('empty list says no findings', (tester) async {
    final summary = fakeSummary(total: 0, grade: 'A', bySeverity: const {});
    await pumpResults(
      tester,
      scan: _doneScan(summary, _coverage12()),
      page: (key) => const FindingsPage(total: 0, items: []),
    );
    expect(
      find.text('Nothing to fix — this scan came back clean'),
      findsOneWidget,
    );
    expect(find.text('No findings.'), findsOneWidget);
  });

  testWidgets('the page narrows to a phone without overflow', (tester) async {
    await pumpResults(tester, width: 390);
    await expand(tester, _sqlTitle);
    expect(tester.takeException(), isNull);
    expect(find.text('2 things to fix before you share this'), findsOneWidget);
  });
}

List<int> _ids(int from, int to) => [for (var i = from; i <= to; i++) i];
