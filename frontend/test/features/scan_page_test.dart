import 'dart:async';
import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_riverpod/misc.dart' show Override;
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:vibescan_frontend/core/api_client.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/core/theme.dart';
import 'package:vibescan_frontend/features/scan_progress/scan_page.dart';
import 'package:vibescan_frontend/features/scan_progress/step_log.dart';
import 'package:vibescan_frontend/features/scan_progress/waiting_screen.dart';

import '../support/fakes.dart';

http.Response jsonResponse(Object body, [int status = 200]) {
  return http.Response(
    jsonEncode(body),
    status,
    headers: {'content-type': 'application/json'},
  );
}

ApiClient apiWith(MockClient mock) {
  return ApiClient(base: Uri.parse('http://127.0.0.1:8000'), inner: mock);
}

Widget harness(List<Override> overrides) {
  final router = GoRouter(
    initialLocation: '/scans/abc',
    routes: [
      GoRoute(
        path: '/',
        builder: (_, _) => const Scaffold(body: Text('HOME ROUTE')),
      ),
      GoRoute(
        path: '/scans/:id',
        builder: (_, s) => ScanPage(scanId: s.pathParameters['id']!),
      ),
      GoRoute(
        path: '/scans/:id/findings',
        builder: (_, _) => const Scaffold(body: Text('FINDINGS ROUTE')),
      ),
    ],
  );
  return ProviderScope(
    overrides: overrides,
    retry: (_, _) => null,
    child: MaterialApp.router(theme: buildTheme(), routerConfig: router),
  );
}

/// A tall view: the step log is a lazy list, and eight steps push the failure
/// card past the default 600 px viewport's cache extent.
void useTallView(WidgetTester tester) {
  tester.view.physicalSize = const Size(800, 1600);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
}

ScanEvent event(String message, {String level = 'info', int minute = 0}) {
  return ScanEvent(
    ts: DateTime.utc(2026, 10, 16, 12, minute, 2),
    phase: 'bandit',
    level: level,
    message: message,
    progressPct: 30,
  );
}

/// An ApiClient whose cancel fails with something that is not an ApiException.
class _ThrowingApi extends ApiClient {
  _ThrowingApi()
    : super(
        base: Uri.parse('http://127.0.0.1:8000'),
        inner: MockClient((_) async => fail('no HTTP call expected')),
      );

  @override
  Future<void> cancelScan(String id) async => throw StateError('boom');
}

void main() {
  final neverCalled = MockClient((_) async => fail('no HTTP call expected'));

  testWidgets('running scan shows the waiting screen with a step log', (
    tester,
  ) async {
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        scanProvider.overrideWith(
          (ref, id) => Stream.value(
            fakeScan(
              id: id,
              status: 'running',
              phase: 'bandit',
              progress: 55,
              events: [event('Running Bandit')],
            ),
          ),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.byType(WaitingScreen), findsOneWidget);
    expect(find.byKey(const Key('scan-cancel')), findsOneWidget);
    expect(find.text('55 %'), findsOneWidget);
    expect(find.text('Running Bandit…'), findsOneWidget);
    expect(find.byType(PhaseStepper), findsNothing);
    await tester.tap(find.byKey(const Key('scan-show-log')));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pump(const Duration(milliseconds: 16));
    expect(find.byType(PhaseStepper), findsOneWidget);
    expect(find.text('Running Bandit'), findsOneWidget);
    expect(find.byKey(const Key('scan-failure')), findsNothing);
    expect(find.text('FINDINGS ROUTE'), findsNothing);
  });

  testWidgets(
    'failed scan shows an error card with the backend error and a hint, no Cancel',
    (tester) async {
      useTallView(tester);
      await tester.pumpWidget(
        harness([
          apiClientProvider.overrideWithValue(apiWith(neverCalled)),
          scanProvider.overrideWith(
            (ref, id) => Stream.value(
              fakeScan(
                id: id,
                status: 'failed',
                phase: 'extract',
                progress: 5,
                error: 'archive_rejected: too_many_files',
              ),
            ),
          ),
        ]),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 300));
      expect(find.byKey(const Key('scan-failure')), findsOneWidget);
      expect(find.textContaining('too_many_files'), findsWidgets);
      expect(
        find.textContaining('Zip only your source folder'),
        findsOneWidget,
      );
      expect(find.byKey(const Key('scan-cancel')), findsNothing);
    },
  );

  testWidgets('cancelled scan shows the cancelled card and no Cancel button', (
    tester,
  ) async {
    useTallView(tester);
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        scanProvider.overrideWith(
          (ref, id) => Stream.value(
            fakeScan(
              id: id,
              status: 'cancelled',
              phase: 'bandit',
              progress: 40,
            ),
          ),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.byKey(const Key('scan-failure')), findsOneWidget);
    expect(find.text('Scan cancelled'), findsOneWidget);
    expect(find.byKey(const Key('scan-cancel')), findsNothing);
    expect(find.text('FINDINGS ROUTE'), findsNothing);
  });

  testWidgets('a scan seen finishing refreshes projects and stats once', (
    tester,
  ) async {
    var projects = 0;
    var stats = 0;
    final live = StreamController<ScanSummary>();
    addTearDown(live.close);
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        scanProvider.overrideWith((ref, id) => live.stream),
        projectsProvider.overrideWith((ref) async {
          projects++;
          return <Project>[];
        }),
        statsOverviewProvider.overrideWith((ref) async {
          stats++;
          return const StatsOverview();
        }),
      ]),
    );
    final container = ProviderScope.containerOf(
      tester.element(find.byType(ScanPage)),
    );
    container.listen(projectsProvider, (_, _) {});
    container.listen(statsOverviewProvider, (_, _) {});
    await container.read(projectsProvider.future);
    await container.read(statsOverviewProvider.future);
    live.add(fakeScan(status: 'running'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect((projects, stats), (1, 1));
    live.add(fakeScan(status: 'done', phase: 'done', progress: 100));
    await tester.pump();
    await tester.pump(kCompleteHold + const Duration(milliseconds: 300));
    await container.read(projectsProvider.future);
    await container.read(statsOverviewProvider.future);
    expect((projects, stats), (2, 2));
    expect(find.text('FINDINGS ROUTE'), findsOneWidget);
  });

  testWidgets('a reload onto a done scan stays put', (tester) async {
    tester.view.physicalSize = const Size(1000, 1800);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        scanProvider.overrideWith(
          (ref, id) => Stream.value(
            fakeScan(
              id: id,
              status: 'done',
              phase: 'done',
              progress: 100,
              summary: fakeSummary(),
              events: [event('bandit finished')],
            ),
          ),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.text('FINDINGS ROUTE'), findsNothing);
    expect(find.text('bandit finished'), findsOneWidget);
    await tester.tap(find.byKey(const Key('log-view-results')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.text('FINDINGS ROUTE'), findsOneWidget);
  });

  testWidgets('Back on a deep link goes to the dashboard', (tester) async {
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        scanProvider.overrideWith(
          (ref, id) => Stream.value(
            fakeScan(id: id, status: 'done', phase: 'done', progress: 100),
          ),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump();
    await tester.tap(find.byKey(const Key('app-back')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 500));
    expect(find.text('HOME ROUTE'), findsOneWidget);
  });

  testWidgets('Cancel posts to /api/scans/{id}/cancel', (tester) async {
    final calls = <String>[];
    final mock = MockClient((req) async {
      calls.add('${req.method} ${req.url.path}');
      if (req.url.path.endsWith('/cancel')) {
        return jsonResponse({'status': 'cancelling'}, 202);
      }
      return jsonResponse({'items': <Object>[]});
    });
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(mock)),
        scanProvider.overrideWith(
          (ref, id) => Stream.value(
            fakeScan(id: id, status: 'queued', phase: 'queued', progress: 0),
          ),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    await tester.tap(find.byKey(const Key('scan-cancel')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(calls, contains('POST /api/scans/abc/cancel'));
    expect(find.textContaining('Cancelling'), findsOneWidget);
  });

  testWidgets('a failed Cancel call shows the API error in a snackbar', (
    tester,
  ) async {
    final mock = MockClient((req) async {
      return jsonResponse({
        'error': {
          'code': 'conflict',
          'message': 'Scan already finished.',
          'hint': 'Refresh the page.',
        },
      }, 409);
    });
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(mock)),
        scanProvider.overrideWith(
          (ref, id) => Stream.value(fakeScan(id: id, status: 'running')),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    await tester.tap(find.byKey(const Key('scan-cancel')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.textContaining('Scan already finished.'), findsOneWidget);
  });

  testWidgets('non-API failure in Cancel shows a snackbar', (tester) async {
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(_ThrowingApi()),
        scanProvider.overrideWith(
          (ref, id) => Stream.value(fakeScan(id: id, status: 'running')),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    await tester.tap(find.byKey(const Key('scan-cancel')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(
      find.text('Could not cancel the scan. Please try again.'),
      findsOneWidget,
    );
  });

  testWidgets('bidi and C1 characters in errors and events are escaped', (
    tester,
  ) async {
    // Tall viewport so the lazily built event list below the cards is built.
    tester.view.physicalSize = const Size(1000, 1800);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        scanProvider.overrideWith(
          (ref, id) => Stream.value(
            fakeScan(
              id: id,
              status: 'failed',
              phase: 'extract',
              error: 'bad name gp\u202Etxt.exe',
              events: [event('skipped a\u202Eb\u0085c')],
            ),
          ),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.textContaining('gp\\u202Etxt.exe'), findsWidgets);
    expect(find.text('skipped a\\u202Eb\\u0085c'), findsOneWidget);
    expect(find.textContaining('\u202E'), findsNothing);
  });

  test(
    'phaseStepIndex maps every pipeline phase onto one of the eight steps',
    () {
      expect(kScanPagePhases, [
        'queued',
        'extract',
        'inventory',
        'bandit',
        'semgrep',
        'analyzers',
        'summary',
        'done',
      ]);
      expect(phaseStepIndex('queued', 'queued'), 0);
      expect(phaseStepIndex('extract', 'running'), 1);
      expect(phaseStepIndex('inventory', 'running'), 2);
      expect(phaseStepIndex('bandit', 'running'), 3);
      expect(phaseStepIndex('semgrep', 'running'), 4);
      expect(phaseStepIndex('analyzers', 'running'), 5);
      expect(phaseStepIndex('ai_review', 'running'), 5);
      expect(phaseStepIndex('summary', 'running'), 6);
      expect(phaseStepIndex('done', 'done'), 7);
      expect(
        phaseStepIndex('bandit', 'done'),
        7,
        reason: 'a finished scan is always on the last step',
      );
      expect(phaseStepIndex('weird', 'running'), 0);
    },
  );

  test('ScanFailureCard.hintFor distinguishes cancelled, rejected archive and '
      'generic failures', () {
    expect(
      ScanFailureCard.hintFor(fakeScan(status: 'cancelled')),
      contains('cancelled'),
    );
    expect(
      ScanFailureCard.hintFor(
        fakeScan(status: 'failed', error: 'archive_rejected: encrypted'),
      ),
      contains('Zip only your source folder'),
    );
    expect(
      ScanFailureCard.hintFor(
        fakeScan(status: 'failed', error: 'bandit exited 2'),
      ),
      contains('setup.cmd / setup.sh'),
    );
  });

  testWidgets('EventList shows the newest events first and caps at max', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        theme: buildTheme(),
        home: Scaffold(
          body: SingleChildScrollView(
            child: EventList(
              max: 2,
              events: [
                event('first', minute: 1),
                event('second', minute: 2),
                event('third', minute: 3),
              ],
            ),
          ),
        ),
      ),
    );
    expect(find.text('first'), findsNothing);
    expect(find.text('second'), findsOneWidget);
    expect(find.text('third'), findsOneWidget);
    final third = tester.getTopLeft(find.text('third')).dy;
    final second = tester.getTopLeft(find.text('second')).dy;
    expect(third, lessThan(second));
  });

  testWidgets('an incomplete done scan says Nothing scanned', (tester) async {
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        scanProvider.overrideWith(
          (ref, id) => Stream.value(
            fakeScan(
              id: id,
              status: 'done',
              phase: 'done',
              progress: 100,
              summary: fakeSummary(
                grade: null,
                incomplete: true,
                total: 0,
                scanners: const {
                  'semgrep': ScannerRun(status: 'ran'),
                  'analyzer': ScannerRun(status: 'ran'),
                },
              ),
            ),
          ),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 700));
    expect(find.text('FINDINGS ROUTE'), findsNothing);
    expect(find.text('Nothing scanned'), findsOneWidget);
    expect(find.textContaining('skipped:'), findsOneWidget);
  });

  testWidgets('a complete done scan is not Nothing scanned', (tester) async {
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        scanProvider.overrideWith(
          (ref, id) => Stream.value(
            fakeScan(
              id: id,
              status: 'done',
              phase: 'done',
              progress: 100,
              summary: fakeSummary(
                scanners: const {
                  'bandit': ScannerRun(status: 'ran'),
                  'semgrep': ScannerRun(status: 'ran'),
                  'analyzer': ScannerRun(status: 'ran'),
                },
              ),
            ),
          ),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 700));
    expect(find.text('Nothing scanned'), findsNothing);
    expect(find.textContaining('skipped:'), findsNothing);
  });

  testWidgets('escapes bidi characters in the scan mode', (tester) async {
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        scanProvider.overrideWith(
          (ref, id) => Stream.value(
            ScanSummary(
              id: id,
              mode: 'fu\u202Ell',
              categories: const <String>[],
              status: 'done',
              phase: 'done',
              progressPct: 100,
              events: const <ScanEvent>[],
            ),
          ),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.textContaining('\u202E'), findsNothing);
    expect(find.textContaining('fu\\u202Ell'), findsOneWidget);
  });

  testWidgets('the step list shows Analyzers between Semgrep and Summary', (
    tester,
  ) async {
    useTallView(tester);
    await tester.pumpWidget(
      harness([
        apiClientProvider.overrideWithValue(apiWith(neverCalled)),
        scanProvider.overrideWith(
          (ref, id) => Stream.value(
            fakeScan(
              id: id,
              status: 'running',
              phase: 'analyzers',
              progress: 80,
            ),
          ),
        ),
      ]),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 300));
    expect(find.text('Checking routes and settings…'), findsOneWidget);
    await tester.tap(find.byKey(const Key('scan-show-log')));
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pump(const Duration(milliseconds: 16));
    expect(find.byType(PhaseStepper), findsOneWidget);
    double top(String label) => tester.getTopLeft(find.text(label)).dy;
    expect(top('Bandit'), lessThan(top('Semgrep')));
    expect(top('Semgrep'), lessThan(top('Analyzers')));
    expect(top('Analyzers'), lessThan(top('Summary')));
  });
}
