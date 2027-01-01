import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:go_router/go_router.dart';
import 'package:vibescan_frontend/app.dart';
import 'package:vibescan_frontend/core/models.dart';
import 'package:vibescan_frontend/core/navigation.dart';
import 'package:vibescan_frontend/core/providers.dart';
import 'package:vibescan_frontend/features/honeypot/honeypot_alerts.dart';
import 'package:vibescan_frontend/features/dashboard/dashboard_page.dart';
import 'package:vibescan_frontend/features/results/results_page.dart';
import 'package:vibescan_frontend/features/results/segments.dart';
import 'package:vibescan_frontend/features/scan_progress/scan_page.dart';

import '../support/fakes.dart';

Stream<ScanSummary> finishesWhileOpen(String id) async* {
  yield fakeScan(id: id, status: 'running', phase: 'bandit', progress: 40);
  await Future<void>.delayed(const Duration(milliseconds: 100));
  yield fakeScan(
    id: id,
    status: 'done',
    phase: 'done',
    progress: 100,
    summary: fakeSummary(),
  );
}

Stream<ScanSummary> alreadyDone(String id) {
  return Stream.value(
    fakeScan(
      id: id,
      status: 'done',
      phase: 'done',
      progress: 100,
      summary: fakeSummary(),
    ),
  );
}

/// The real route table and shell, with the data providers faked.
Widget app(
  GoRouter router,
  WidgetTester tester,
  Stream<ScanSummary> Function(String id) scanStream,
) {
  tester.view.physicalSize = const Size(1200, 900);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  return ProviderScope(
    key: UniqueKey(),
    retry: (_, _) => null,
    overrides: [
      honeypotWatchIntervalProvider.overrideWithValue(Duration.zero),
      healthProvider.overrideWith((ref) async => fakeHealth()),
      scansProvider.overrideWith((ref) async => <ScanSummary>[]),
      projectsProvider.overrideWith((ref) async => <Project>[]),
      statsOverviewProvider.overrideWith((ref) async => const StatsOverview()),
      categoriesProvider.overrideWith((ref) async => fakeCategories),
      findingsProvider.overrideWith(
        (ref, key) async => const FindingsPage(total: 0, items: <Finding>[]),
      ),
      segmentCountsProvider.overrideWith(
        (ref, id) async =>
            const SegmentCounts(all: 0, fixSoon: 0, worthALook: 0, done: 0),
      ),
      scanProvider.overrideWith((ref, id) => scanStream(id)),
    ],
    child: VibeScanApp(router: router),
  );
}

Future<void> settle(WidgetTester tester) async {
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 400));
  await tester.pump(const Duration(milliseconds: 400));
}

void main() {
  test('scanRoute: finished open findings, live open progress', () {
    expect(scanRoute('a', 'done'), '/scans/a/findings');
    expect(scanRoute('a', 'failed'), '/scans/a/findings');
    expect(scanRoute('a', 'cancelled'), '/scans/a/findings');
    expect(scanRoute('a', 'queued'), '/scans/a');
    expect(scanRoute('a', 'running'), '/scans/a');
  });

  testWidgets('a live transition to done replaces the progress page', (
    tester,
  ) async {
    final router = buildRouter();
    addTearDown(router.dispose);
    await tester.pumpWidget(app(router, tester, finishesWhileOpen));
    await settle(tester);
    expect(find.byType(DashboardPage), findsOneWidget);
    router.push('/scans/abc');
    await settle(tester);
    expect(find.byType(ResultsPage), findsOneWidget);
    expect(find.byType(ScanPage), findsNothing);
    await tester.tap(find.byKey(const Key('app-back')));
    await settle(tester);
    expect(find.byType(DashboardPage), findsOneWidget);
    expect(find.byType(ScanPage), findsNothing);
  });

  testWidgets('the findings activity icon opens the log; Back returns', (
    tester,
  ) async {
    final router = buildRouter();
    addTearDown(router.dispose);
    await tester.pumpWidget(app(router, tester, alreadyDone));
    await settle(tester);
    router.push('/scans/abc/findings');
    await settle(tester);
    await tester.tap(find.byTooltip('Step log'));
    await settle(tester);
    expect(find.byType(ScanPage), findsOneWidget);
    expect(find.byKey(const Key('log-view-results')), findsOneWidget);
    await tester.tap(find.byKey(const Key('app-back')));
    await settle(tester);
    expect(find.byType(ResultsPage), findsOneWidget);
    await tester.tap(find.byKey(const Key('app-back')));
    await settle(tester);
    expect(find.byType(DashboardPage), findsOneWidget);
  });

  testWidgets('a deep link to a done scan stays on the log; Back goes home', (
    tester,
  ) async {
    final router = buildRouter(initialLocation: '/scans/abc');
    addTearDown(router.dispose);
    await tester.pumpWidget(app(router, tester, alreadyDone));
    await settle(tester);
    expect(find.byType(ScanPage), findsOneWidget);
    expect(find.byType(ResultsPage), findsNothing);
    await tester.tap(find.byKey(const Key('app-back')));
    await settle(tester);
    expect(find.byType(DashboardPage), findsOneWidget);
  });

  testWidgets('Back on a deep-linked findings page goes to the dashboard', (
    tester,
  ) async {
    final router = buildRouter(initialLocation: '/scans/abc/findings');
    addTearDown(router.dispose);
    await tester.pumpWidget(app(router, tester, alreadyDone));
    await settle(tester);
    expect(find.byType(ResultsPage), findsOneWidget);
    await tester.tap(find.byKey(const Key('app-back')));
    await settle(tester);
    expect(find.byType(DashboardPage), findsOneWidget);
  });
}
